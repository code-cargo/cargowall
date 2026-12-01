//   Copyright 2026 BoxBuild Inc DBA CodeCargo
//
//   Licensed under the Apache License, Version 2.0 (the "License");
//   you may not use this file except in compliance with the License.
//   You may obtain a copy of the License at
//
//       http://www.apache.org/licenses/LICENSE-2.0
//
//   Unless required by applicable law or agreed to in writing, software
//   distributed under the License is distributed on an "AS IS" BASIS,
//   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//   See the License for the specific language governing permissions and
//   limitations under the License.

//go:build linux

package network

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// minOnLinkBits is the shortest prefix a route can put on the link: one
// shorter covers more than a whole provider allocation (a /32), so it is a
// routing shortcut (2000::/3 dev eth0, ::/1 with 8000::/1), not a link, and
// taking it would let neighbour discovery to most of the Internet pass
// unjudged. A zero-length route is one case of it.
const minOnLinkBits = 32

// How the watch lists again: on a route event it lists at once, then reads
// on until the events have been quiet for onLinkSettle, or for
// onLinkSettleMax at most so that constant churn still converges, and if
// any came meanwhile lists once more. So one change reaches the map with
// no delay, and a burst costs two listings. While a listing or write is
// failing it also lists every onLinkRetry. Variables for tests, as are
// onLinkDump and onLinkNetnsPath.
var (
	onLinkSettle    = 100 * time.Millisecond
	onLinkSettleMax = time.Second
	onLinkRetry     = 10 * time.Second
	onLinkNetnsPath = func() string { return fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()) }
	onLinkDump      = func(c *netlink.Conn) ([]netlink.Message, error) {
		return c.Execute(netlink.Message{
			Header: netlink.Header{Type: unix.RTM_GETROUTE, Flags: netlink.Request | netlink.Dump},
			Data:   []byte{unix.AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // struct rtmsg
		})
	}
)

// OnLinkWatcher keeps the IPv6 destinations on the uplink's link current in
// a set the caller holds (cw_tc_egress's map_onlink_v6). On-link is what
// the routes say, not the addresses (RFC 5942): an address's prefix length
// doesn't put its prefix on the link, a route does, and the kernel adds
// that route itself for a prefix that really is. So the set is, for each
// unicast route out of one of the uplink's interfaces: its destination,
// when that hop has no gateway, and its gateway as a /128 when it has one,
// a gateway being a neighbour even when it is in no prefix (default via
// … onlink on a /128-addressed interface). Single and multipath routes
// alike. Only the routes the FIB holds: a cached entry (a path-MTU or
// redirect exception, RTM_F_CLONED) is a /128 for one destination however
// far off, so it is never taken. A prefix inside a shorter one in the set
// is left out (a gateway in the link's /64), as the shorter one already
// covers it and the map is small. The uplink's interfaces are the TC interface and every master
// above it (eno1 in bond0 in vmbr0), read once at the start: the addresses
// and routes of a bridged uplink are its top master's. Only masters are
// followed: an interface stacked on the TC interface that is not its
// master (a VLAN or macvlan holding the address while TC sits on the
// parent) is not, so its routes are not in the set; attaching to that
// interface itself is what covers it.
//
// Neighbour discovery to a destination in the set always passes; see
// icmp6_link_passes in bpf/verdict.h. A gap costs this: a neighbour that
// solicits this host from an address outside the set gets no advertisement
// unless a rule allows ICMP to it, so it can't resolve this host, and that
// drop is unreported (the kernel's own neighbour discovery; an Info line).
// This host's own resolution, by multicast, still works. Link-local
// destinations and gateways are left out: ICMPv6 to fe80::/10 passes
// anyway.
type OnLinkWatcher struct {
	events *netlink.Conn // subscribed to the IPv6 route group
	list   *netlink.Conn
	// netns is the namespace watched, held for a redial from run's thread
	// (relist). Nil when it could not be opened: the watch runs all the
	// same, and a failed listing keeps its socket, retried as any failure.
	// Nil is safe to Close.
	netns   *os.File
	ifaces  map[int]bool // the uplink's interfaces, by index
	ifname  string
	put     func(netip.Prefix) error
	del     func(netip.Prefix) error
	logger  *slog.Logger
	listing atomic.Int64 // how many listings the watch has made

	mu   sync.Mutex // guards have: write changes it from run, Prefixes reads it from anywhere
	have map[netip.Prefix]bool

	// Not guarded, and needing no lock: only the constructor touches
	// these before run starts, and only run after.
	emptyNoted bool
	failing    bool                  // a write or listing has failed and none succeeded since
	shortNoted map[netip.Prefix]bool // short on-link routes said once

	closing atomic.Bool
	done    chan struct{}
}

// WatchOnLinkV6 writes what is on ifname's link (OnLinkWatcher) through put
// before it returns, and then, on a goroutine of its own, keeps it current
// as the routes of the uplink's interfaces change: put for what comes, del
// for what goes. The sockets are made in the calling thread's network
// namespace, so that is the one watched. It fails only when the sockets or
// the first listing do; a write that fails is logged, and tried again at
// the next route event or after onLinkRetry, whichever comes first.
func WatchOnLinkV6(ifname string, put, del func(netip.Prefix) error, logger *slog.Logger) (*OnLinkWatcher, error) {
	ifaces := map[int]bool{}
	for i, name := range masterChain(ifname) {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			if i == 0 {
				return nil, fmt.Errorf("interface %s: %w", ifname, err)
			}
			break
		}
		ifaces[ifi.Index] = true
	}
	// run's goroutine may be on any thread, and a thread of another
	// namespace would list that one's routes. Only a redial needs it, so
	// the watch never fails for want of it.
	netns, err := os.Open(onLinkNetnsPath())
	if err != nil {
		logger.Debug("Cannot hold the network namespace; a failed IPv6 route listing will be retried on the same socket",
			"interface", ifname, "error", err)
		netns = nil
	}
	events, err := netlink.Dial(unix.NETLINK_ROUTE, &netlink.Config{Groups: unix.RTMGRP_IPV6_ROUTE})
	if err != nil {
		_ = netns.Close()
		return nil, fmt.Errorf("subscribe to IPv6 route events: %w", err)
	}
	list, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		_ = events.Close()
		_ = netns.Close()
		return nil, fmt.Errorf("dial rtnetlink: %w", err)
	}
	w := &OnLinkWatcher{
		events: events, list: list, netns: netns, ifaces: ifaces, ifname: ifname,
		put: put, del: del, logger: logger,
		have: map[netip.Prefix]bool{}, shortNoted: map[netip.Prefix]bool{},
		done: make(chan struct{}),
	}
	// Subscribed first, so a change during the listing comes after it.
	want, err := w.listOnLink()
	if err != nil {
		_ = events.Close()
		_ = list.Close()
		_ = netns.Close()
		return nil, err
	}
	w.write(want)
	go w.run()
	return w, nil
}

// Prefixes is what the watcher has written, sorted.
func (w *OnLinkWatcher) Prefixes() []netip.Prefix {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]netip.Prefix, 0, len(w.have))
	for p := range w.have {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

// Close stops the watch, and returns once the last write has been made.
func (w *OnLinkWatcher) Close() error {
	if w.closing.Swap(true) {
		return nil
	}
	_ = w.events.Close()
	<-w.done
	_ = w.netns.Close()
	return w.list.Close()
}

func (w *OnLinkWatcher) run() {
	defer close(w.done)
	for {
		var deadline time.Time
		if w.failing {
			deadline = time.Now().Add(onLinkRetry)
		}
		changed, ok := w.receive(deadline)
		if !ok {
			return
		}
		if !changed && !w.failing {
			continue
		}
		w.relist()
		if !changed {
			continue
		}
		more, ok := w.settle()
		if !ok {
			return
		}
		if more {
			w.relist()
		}
	}
}

// relist lists the routes and writes what they put on the link. A listing
// that fails redials the listing socket, in the namespace watched: a dump
// that failed part-way may leave the rest of its reply unread, and every
// later request on that socket would read the one before's. A redial that
// fails is the same failing spell, tried again at the next retry.
func (w *OnLinkWatcher) relist() {
	want, err := w.listOnLink()
	if err == nil {
		w.write(want)
		return
	}
	w.noteFailure(err)
	if w.netns == nil {
		return
	}
	if list, derr := netlink.Dial(unix.NETLINK_ROUTE, &netlink.Config{NetNS: int(w.netns.Fd())}); derr == nil {
		_ = w.list.Close()
		w.list = list
	}
}

// settle reads route events until none has come for onLinkSettle, or for
// onLinkSettleMax since it began. more is whether any came; ok false when
// the watch is to stop.
func (w *OnLinkWatcher) settle() (more, ok bool) {
	end := time.Now().Add(onLinkSettleMax)
	for time.Now().Before(end) {
		quiet := time.Now().Add(onLinkSettle)
		if quiet.After(end) {
			quiet = end
		}
		changed, ok := w.receive(quiet)
		if !ok {
			return more, false
		}
		if !changed {
			return more, true
		}
		more = true
	}
	return more, true
}

// receive waits for route events until deadline (none when zero). changed
// is whether a route came or went, or events were lost (ENOBUFS), whatever
// interface they name: what a notification says is not enough to judge
// the link by (a replaced route names only the new one; a dump that a
// concurrent change made inconsistent is repaired only by listing again),
// so any change lists. False for ok when the watch is to stop.
func (w *OnLinkWatcher) receive(deadline time.Time) (changed, ok bool) {
	if err := w.events.SetReadDeadline(deadline); err != nil {
		if !w.closing.Load() {
			w.logger.Warn("IPv6 route events stopped; the on-link destinations are no longer kept current",
				"interface", w.ifname, "error", err)
		}
		return false, false
	}
	msgs, err := w.events.Receive()
	if w.closing.Load() {
		return false, false
	}
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return false, true
	case errors.Is(err, unix.ENOBUFS):
		return true, true
	case err != nil:
		w.logger.Warn("IPv6 route events stopped; the on-link destinations are no longer kept current",
			"interface", w.ifname, "error", err)
		return false, false
	}
	for _, m := range msgs {
		if m.Header.Type == unix.RTM_NEWROUTE || m.Header.Type == unix.RTM_DELROUTE {
			return true, true
		}
	}
	return false, true
}

// listOnLink lists the IPv6 routes and returns what they put on the link.
func (w *OnLinkWatcher) listOnLink() (map[netip.Prefix]bool, error) {
	w.listing.Add(1)
	routes, err := onLinkDump(w.list)
	if err != nil {
		return nil, fmt.Errorf("list IPv6 routes: %w", err)
	}
	want := map[netip.Prefix]bool{}
	for _, m := range routes {
		on, short := onLinkOfRoute(m.Data, w.ifaces)
		for _, p := range on {
			want[p] = true
		}
		for _, p := range short {
			if !w.shortNoted[p] {
				w.shortNoted[p] = true
				w.logger.Info("An on-link route shorter than /32 is not taken for the link: neighbour discovery "+
					"to a destination in it is judged by policy", "interface", w.ifname, "prefix", p.String())
			}
		}
	}
	dropCovered(want)
	return want, nil
}

// dropCovered removes from set each prefix a shorter one in it contains.
func dropCovered(set map[netip.Prefix]bool) {
	for p := range set {
		for q := range set {
			if q.Bits() < p.Bits() && q.Contains(p.Addr()) {
				delete(set, p)
				break
			}
		}
	}
}

// write makes the set want: every put, then every delete, whatever fails,
// what failed logged once per failing spell and tried again (run). Puts
// first, as a covered entry and the one that covers it swap (a gateway's
// /128 goes as its /64 comes): the trie holds both for a moment, never
// neither.
func (w *OnLinkWatcher) write(want map[netip.Prefix]bool) {
	w.mu.Lock()
	add, gone := diffPrefixes(w.have, want)
	var errs []error
	for _, p := range add {
		if err := w.put(p); err != nil {
			errs = append(errs, fmt.Errorf("add on-link %s: %w", p, err))
			continue
		}
		w.have[p] = true
	}
	for _, p := range gone {
		if err := w.del(p); err != nil {
			errs = append(errs, fmt.Errorf("remove on-link %s: %w", p, err))
			continue
		}
		delete(w.have, p)
	}
	w.mu.Unlock()
	if err := errors.Join(errs...); err != nil {
		w.noteFailure(err)
	} else {
		w.failing = false
	}
	if len(want) == 0 && !w.emptyNoted {
		w.emptyNoted = true
		w.logger.Info("No IPv6 on-link destinations on the interface: a neighbour that solicits this host from "+
			"outside fe80::/10 gets no advertisement unless a rule allows ICMP to it", "interface", w.ifname)
	}
}

// noteFailure logs err unless a failure has been logged since the last
// success.
func (w *OnLinkWatcher) noteFailure(err error) {
	if w.failing {
		return
	}
	w.failing = true
	w.logger.Warn("Cannot keep the IPv6 on-link destinations current; retrying at the next route event "+
		"or every "+onLinkRetry.String(), "interface", w.ifname, "error", err)
}

// diffPrefixes is what want adds to have, and what have holds that want
// does not, each sorted.
func diffPrefixes(have, want map[netip.Prefix]bool) (add, gone []netip.Prefix) {
	for p := range want {
		if !have[p] {
			add = append(add, p)
		}
	}
	for p := range have {
		if !want[p] {
			gone = append(gone, p)
		}
	}
	cmp := func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) }
	slices.SortFunc(add, cmp)
	slices.SortFunc(gone, cmp)
	return add, gone
}

// linkLocal is fe80::/10, whose ICMPv6 always passes and is left out.
var linkLocal = netip.MustParsePrefix("fe80::/10")

// onLinkOfRoute reads an RTM_NEWROUTE message (struct rtmsg: family,
// dst_len, src_len, tos, table, protocol, scope, type, flags; then
// attributes) for a unicast IPv6 route outside the local table, and not a
// cached entry (RTM_F_CLONED in rtm_flags): what of it
// is on the link of ifaces (OnLinkWatcher). For each hop out of one of
// ifaces, its gateway as a /128, or with none the route's destination,
// unless that is shorter than minOnLinkBits (short says it).
func onLinkOfRoute(data []byte, ifaces map[int]bool) (on, short []netip.Prefix) {
	if len(data) < unix.SizeofRtMsg || data[0] != unix.AF_INET6 || data[7] != unix.RTN_UNICAST ||
		binary.NativeEndian.Uint32(data[8:12])&unix.RTM_F_CLONED != 0 {
		return nil, nil
	}
	bits := int(data[1])
	dst, table, hops := routeAttrs(data[unix.SizeofRtMsg:])
	if table == 0 {
		table = uint32(data[4])
	}
	if table == unix.RT_TABLE_LOCAL {
		return nil, nil
	}
	if !dst.IsValid() {
		dst = netip.IPv6Unspecified()
	}
	for _, h := range hops {
		if !ifaces[h.oif] {
			continue
		}
		if h.gateway.IsValid() {
			if p, ok := v6Prefix(h.gateway, 128); ok && !slices.Contains(on, p) {
				on = append(on, p)
			}
			continue
		}
		p, ok := v6Prefix(dst, bits)
		switch {
		case !ok || slices.Contains(on, p) || slices.Contains(short, p):
		case bits < minOnLinkBits:
			short = append(short, p)
		default:
			on = append(on, p)
		}
	}
	return on, short
}

// v6Prefix is addr/bits masked, unless addr is invalid, loopback or
// link-local.
func v6Prefix(addr netip.Addr, bits int) (netip.Prefix, bool) {
	if !addr.Is6() || addr.Is4In6() || addr.IsLoopback() || bits > 128 {
		return netip.Prefix{}, false
	}
	p, err := addr.Prefix(bits)
	if err != nil || linkLocal.Overlaps(p) && p.Bits() >= linkLocal.Bits() {
		return netip.Prefix{}, false
	}
	return p, true
}
