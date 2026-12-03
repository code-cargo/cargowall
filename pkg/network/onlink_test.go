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
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/code-cargo/cargowall/internal/testenv"
)

// routeMsg is an RTM_NEWROUTE message's body: struct rtmsg, then attrs.
func routeMsg(t *testing.T, typ uint8, bits uint8, table uint8, attrs func(*netlink.AttributeEncoder)) []byte {
	t.Helper()
	ae := netlink.NewAttributeEncoder()
	attrs(ae)
	b, err := ae.Encode()
	require.NoError(t, err)
	hdr := make([]byte, unix.SizeofRtMsg)
	hdr[0], hdr[1], hdr[4], hdr[7] = unix.AF_INET6, bits, table, typ
	return append(hdr, b...)
}

func TestOnLinkOfRoute(t *testing.T) {
	pfx := netip.MustParsePrefix
	a16 := func(s string) []byte { a := netip.MustParseAddr(s).As16(); return a[:] }
	route := func(bits uint8, table uint8, attrs func(*netlink.AttributeEncoder)) []byte {
		return routeMsg(t, unix.RTN_UNICAST, bits, table, attrs)
	}
	dev := func(dst string, oif uint32) func(*netlink.AttributeEncoder) {
		return func(ae *netlink.AttributeEncoder) {
			if dst != "" {
				ae.Bytes(unix.RTA_DST, a16(dst))
			}
			ae.Uint32(unix.RTA_OIF, oif)
		}
	}
	ifaces := map[int]bool{7: true, 9: true} // a port (7) and its bridge (9)
	for _, c := range []struct {
		name      string
		msg       []byte
		on, short []netip.Prefix
	}{
		{"on-link route", route(64, unix.RT_TABLE_MAIN, dev("2001:db8:5::", 7)), []netip.Prefix{pfx("2001:db8:5::/64")}, nil},
		{"on the master", route(64, unix.RT_TABLE_MAIN, dev("2001:db8:5::", 9)), []netip.Prefix{pfx("2001:db8:5::/64")}, nil},
		{"another interface's", route(64, unix.RT_TABLE_MAIN, dev("2001:db8:5::", 8)), nil, nil},
		{"the local table", route(64, unix.RT_TABLE_LOCAL, dev("2001:db8:5::", 7)), nil, nil},
		{"the local table, by RTA_TABLE", route(64, unix.RT_TABLE_COMPAT, func(ae *netlink.AttributeEncoder) {
			dev("2001:db8:5::", 7)(ae)
			ae.Uint32(unix.RTA_TABLE, unix.RT_TABLE_LOCAL)
		}), nil, nil},
		{"link-local", route(64, unix.RT_TABLE_MAIN, dev("fe80::", 7)), nil, nil},
		// The floor: a /32 is a link, anything shorter is a shortcut.
		{"a /32", route(32, unix.RT_TABLE_MAIN, dev("2001:db8::", 7)), []netip.Prefix{pfx("2001:db8::/32")}, nil},
		{"a /31", route(31, unix.RT_TABLE_MAIN, dev("2001:db8::", 7)), nil, []netip.Prefix{pfx("2001:db8::/31")}},
		{"zero-length", route(0, unix.RT_TABLE_MAIN, dev("", 7)), nil, []netip.Prefix{pfx("::/0")}},
		{"the split default's low half", route(1, unix.RT_TABLE_MAIN, dev("", 7)), nil, []netip.Prefix{pfx("::/1")}},
		{"the split default's high half", route(1, unix.RT_TABLE_MAIN, dev("8000::", 7)), nil, []netip.Prefix{pfx("8000::/1")}},
		// A gateway is a neighbour: on the link as a /128, whatever order
		// the attributes come in, and whatever the route's length; the
		// destination through it is not.
		{"gateway after the interface", route(64, unix.RT_TABLE_MAIN, func(ae *netlink.AttributeEncoder) {
			dev("2001:db8:70::", 7)(ae)
			ae.Bytes(unix.RTA_GATEWAY, a16("2001:db8:60::1"))
		}), []netip.Prefix{pfx("2001:db8:60::1/128")}, nil},
		{"gateway before the interface", route(0, unix.RT_TABLE_MAIN, func(ae *netlink.AttributeEncoder) {
			ae.Bytes(unix.RTA_GATEWAY, a16("2001:db8::1"))
			ae.Uint32(unix.RTA_OIF, 7)
		}), []netip.Prefix{pfx("2001:db8::1/128")}, nil},
		{"another interface's gateway", route(0, unix.RT_TABLE_MAIN, func(ae *netlink.AttributeEncoder) {
			ae.Bytes(unix.RTA_GATEWAY, a16("2001:db8::1"))
			ae.Uint32(unix.RTA_OIF, 8)
		}), nil, nil},
		{"link-local gateway", route(0, unix.RT_TABLE_MAIN, func(ae *netlink.AttributeEncoder) {
			ae.Bytes(unix.RTA_GATEWAY, a16("fe80::1"))
			ae.Uint32(unix.RTA_OIF, 7)
		}), nil, nil},
		{"multipath: the next hops out of the set", route(0, unix.RT_TABLE_MAIN, func(ae *netlink.AttributeEncoder) {
			ae.Bytes(unix.RTA_MULTIPATH, bytes.Join([][]byte{
				nexthop(7, a16("2001:db8::1")), nexthop(8, a16("2001:db8::2")), nexthop(9, a16("2001:db8::3")),
			}, nil))
		}), []netip.Prefix{pfx("2001:db8::1/128"), pfx("2001:db8::3/128")}, nil},
		// A multipath hop out of the set with no gateway puts the
		// destination on the link; one out of another interface does not.
		{"multipath: a hop with no gateway", route(64, unix.RT_TABLE_MAIN, func(ae *netlink.AttributeEncoder) {
			ae.Bytes(unix.RTA_DST, a16("2001:db8:9::"))
			ae.Bytes(unix.RTA_MULTIPATH, bytes.Join([][]byte{nexthop(8, nil), nexthop(7, nil)}, nil))
		}), []netip.Prefix{pfx("2001:db8:9::/64")}, nil},
		{"multipath: no gateway, another interface", route(64, unix.RT_TABLE_MAIN, func(ae *netlink.AttributeEncoder) {
			ae.Bytes(unix.RTA_DST, a16("2001:db8:9::"))
			ae.Bytes(unix.RTA_MULTIPATH, nexthop(8, nil))
		}), nil, nil},
	} {
		on, short := onLinkOfRoute(c.msg, ifaces)
		assert.Equal(t, c.on, on, c.name)
		assert.Equal(t, c.short, short, c.name)
	}
	on, _ := onLinkOfRoute(routeMsg(t, unix.RTN_UNREACHABLE, 64, unix.RT_TABLE_MAIN, dev("2001:db8:5::", 7)), ifaces)
	assert.Empty(t, on, "not unicast")

	// A cached entry (a path-MTU or redirect exception) is never the
	// link: not its destination, though it has no gateway, nor its
	// gateway.
	cloned := func(msg []byte) []byte {
		binary.NativeEndian.PutUint32(msg[8:12], unix.RTM_F_CLONED)
		return msg
	}
	on, short := onLinkOfRoute(cloned(route(128, unix.RT_TABLE_MAIN, dev("2001:db8:c::2", 7))), ifaces)
	assert.Empty(t, on, "a cloned /128 with no gateway")
	assert.Empty(t, short)
	on, _ = onLinkOfRoute(cloned(route(128, unix.RT_TABLE_MAIN, func(ae *netlink.AttributeEncoder) {
		dev("2001:db8:c::2", 7)(ae)
		ae.Bytes(unix.RTA_GATEWAY, a16("2001:db8:60::1"))
	})), ifaces)
	assert.Empty(t, on, "a cloned entry's gateway")
}

// A prefix inside a shorter one in the set is left out: a gateway in the
// link's /64 is written only while the /64 is not.
func TestDropCovered(t *testing.T) {
	p := netip.MustParsePrefix
	set := map[netip.Prefix]bool{
		p("2001:db8:1::/64"): true, p("2001:db8:1::99/128"): true,
		p("2001:db8:60::1/128"): true, p("2001:db8:2::/48"): true, p("2001:db8:2:5::/64"): true,
	}
	dropCovered(set)
	assert.Equal(t, map[netip.Prefix]bool{
		p("2001:db8:1::/64"): true, p("2001:db8:60::1/128"): true, p("2001:db8:2::/48"): true,
	}, set)
	set = map[netip.Prefix]bool{p("2001:db8:1::99/128"): true}
	dropCovered(set)
	assert.Equal(t, map[netip.Prefix]bool{p("2001:db8:1::99/128"): true}, set, "with the /64 gone it is written")
}

// nexthop is one struct rtnexthop (len, flags, hops, ifindex), with an
// RTA_GATEWAY attribute unless gw is nil.
func nexthop(ifindex uint32, gw []byte) []byte {
	ae := netlink.NewAttributeEncoder()
	if gw != nil {
		ae.Bytes(unix.RTA_GATEWAY, gw)
	}
	attrs, _ := ae.Encode()
	h := make([]byte, unix.SizeofRtNexthop)
	binary.NativeEndian.PutUint16(h[0:2], uint16(unix.SizeofRtNexthop+len(attrs)))
	binary.NativeEndian.PutUint32(h[4:8], ifindex)
	return append(h, attrs...)
}

func TestRouteAttrsHops(t *testing.T) {
	a16 := func(s string) []byte { a := netip.MustParseAddr(s).As16(); return a[:] }
	ae := netlink.NewAttributeEncoder()
	ae.Bytes(unix.RTA_DST, a16("2001:db8:9::"))
	ae.Uint32(unix.RTA_TABLE, 100)
	ae.Bytes(unix.RTA_MULTIPATH, bytes.Join([][]byte{nexthop(3, a16("2001:db8::1")), nexthop(4, nil)}, nil))
	b, err := ae.Encode()
	require.NoError(t, err)
	dst, table, hops := routeAttrs(b)
	assert.Equal(t, netip.MustParseAddr("2001:db8:9::"), dst)
	assert.Equal(t, uint32(100), table)
	assert.Equal(t, []routeHop{{oif: 3, gateway: netip.MustParseAddr("2001:db8::1")}, {oif: 4}}, hops)
	assert.Equal(t, []int{3, 4}, hopIndexes(hops))
}

func TestDiffPrefixes(t *testing.T) {
	p := netip.MustParsePrefix
	have := map[netip.Prefix]bool{p("2001:db8:1::/64"): true, p("2001:db8:2::/64"): true}
	want := map[netip.Prefix]bool{p("2001:db8:2::/64"): true, p("2001:db8:3::/64"): true}
	add, gone := diffPrefixes(have, want)
	assert.Equal(t, []netip.Prefix{p("2001:db8:3::/64")}, add)
	assert.Equal(t, []netip.Prefix{p("2001:db8:1::/64")}, gone)
}

// logBuf is a log destination the watch's goroutine and the test share.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), s)
}

func (l *logBuf) logger() *slog.Logger { return slog.New(slog.NewTextHandler(l, nil)) }

// prefixSet is the caller's side of the watch: what put and del leave. A
// prefix in fail is refused, as a full or broken map would.
type prefixSet struct {
	mu   sync.Mutex
	set  map[netip.Prefix]bool
	fail map[netip.Prefix]bool
	ops  []string // each put and del made, in order
}

func newPrefixSet() *prefixSet {
	return &prefixSet{set: map[netip.Prefix]bool{}, fail: map[netip.Prefix]bool{}}
}

func (s *prefixSet) put(p netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail[p] {
		return errors.New("refused")
	}
	s.set[p] = true
	s.ops = append(s.ops, "put "+p.String())
	return nil
}

func (s *prefixSet) del(p netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail[p] {
		return errors.New("refused")
	}
	delete(s.set, p)
	s.ops = append(s.ops, "del "+p.String())
	return nil
}

func (s *prefixSet) has(p string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set[netip.MustParsePrefix(p)]
}

func (s *prefixSet) setFail(p string, fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail[netip.MustParsePrefix(p)] = fail
}

func (s *prefixSet) all() []netip.Prefix {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []netip.Prefix
	for p := range s.set {
		out = append(out, p)
	}
	return out
}

// A write that fails for one prefix still makes every other, is logged once
// for the spell, and is made at the next change; a delete likewise.
func TestOnLinkWriteKeepsGoing(t *testing.T) {
	p := netip.MustParsePrefix
	set := newPrefixSet()
	var logs logBuf
	w := &OnLinkWatcher{put: set.put, del: set.del, logger: logs.logger(), have: map[netip.Prefix]bool{}}
	const warned = "Cannot keep the IPv6 on-link destinations current"

	set.setFail("2001:db8:2::/64", true)
	w.write(map[netip.Prefix]bool{p("2001:db8:1::/64"): true, p("2001:db8:2::/64"): true, p("2001:db8:3::/64"): true})
	assert.True(t, set.has("2001:db8:1::/64"))
	assert.True(t, set.has("2001:db8:3::/64"), "the put after the failing one is made")
	assert.False(t, set.has("2001:db8:2::/64"))
	assert.Equal(t, 1, logs.count(warned))
	assert.Equal(t, 1, logs.count("2001:db8:2::/64"))

	w.write(map[netip.Prefix]bool{p("2001:db8:1::/64"): true, p("2001:db8:2::/64"): true, p("2001:db8:3::/64"): true})
	assert.Equal(t, 1, logs.count(warned), "once per failing spell")

	set.setFail("2001:db8:2::/64", false)
	set.setFail("2001:db8:1::/64", true)
	w.write(map[netip.Prefix]bool{p("2001:db8:2::/64"): true})
	assert.True(t, set.has("2001:db8:2::/64"), "made at the next change")
	assert.False(t, set.has("2001:db8:3::/64"), "the delete after the failing one is made")
	assert.True(t, set.has("2001:db8:1::/64"), "a failed delete leaves it")
	assert.Equal(t, 1, logs.count(warned), "still the same spell")

	set.setFail("2001:db8:1::/64", false)
	w.write(map[netip.Prefix]bool{p("2001:db8:2::/64"): true})
	assert.False(t, set.has("2001:db8:1::/64"), "the delete is made again")
	assert.Equal(t, []netip.Prefix{p("2001:db8:2::/64")}, w.Prefixes())

	set.setFail("2001:db8:4::/64", true)
	w.write(map[netip.Prefix]bool{p("2001:db8:2::/64"): true, p("2001:db8:4::/64"): true})
	assert.Equal(t, 2, logs.count(warned), "a new spell is logged")
}

// A write puts before it deletes: a gateway's /128 and the /64 that comes
// to cover it are both in the set for a moment, never neither.
func TestOnLinkWritePutsFirst(t *testing.T) {
	p := netip.MustParsePrefix
	set := newPrefixSet()
	var logs logBuf
	w := &OnLinkWatcher{put: set.put, del: set.del, logger: logs.logger(), have: map[netip.Prefix]bool{}}
	w.write(map[netip.Prefix]bool{p("2001:db8:1::99/128"): true})
	w.write(map[netip.Prefix]bool{p("2001:db8:1::/64"): true})
	assert.Equal(t, []string{"put 2001:db8:1::99/128", "put 2001:db8:1::/64", "del 2001:db8:1::99/128"}, set.ops)
}

// withOnLinkTiming sets the watch's settle, its cap and its retry for the
// test.
func withOnLinkTiming(t *testing.T, settle, settleMax, retry time.Duration) {
	t.Helper()
	s, m, r := onLinkSettle, onLinkSettleMax, onLinkRetry
	onLinkSettle, onLinkSettleMax, onLinkRetry = settle, settleMax, retry
	t.Cleanup(func() { onLinkSettle, onLinkSettleMax, onLinkRetry = s, m, r })
}

// onLinkNetns enters a fresh network namespace with no link-local
// addresses made for new interfaces, so a route the test did not add
// (an address's DAD finishing) does not arrive mid-test.
func onLinkNetns(t *testing.T) {
	t.Helper()
	enterNetns(t)
	if _, err := exec.LookPath("ip"); err != nil {
		testenv.SkipUnlessStrict(t, "needs iproute2's ip")
	}
	require.NoError(t, os.WriteFile("/proc/sys/net/ipv6/conf/default/addr_gen_mode", []byte("1"), 0o644))
}

// ipBatch runs ip -batch on lines, as the test's network namespace sees it.
func ipBatch(t *testing.T, lines string) {
	t.Helper()
	cmd := exec.Command("ip", "-batch", "-")
	cmd.Stdin = strings.NewReader(lines)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "ip -batch: %s", out)
}

// ipCmd runs ip with args, as the test's network namespace sees it.
func ipCmd(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	require.NoError(t, err, "ip %v: %s", args, out)
}

// The watch follows the interface's on-link routes as they change during
// the run, takes an address's prefix only through the route the kernel
// adds for it, and leaves out routes through a router and shortcuts.
func TestWatchOnLinkV6(t *testing.T) {
	onLinkNetns(t)
	tap := addTunTap(t, "cwol0", nil, unix.IFF_TAP)
	defer tap.Close()
	other := addTunTap(t, "cwol1", nil, unix.IFF_TAP)
	defer other.Close()
	ip := func(args ...string) { t.Helper(); ipCmd(t, args...) }
	ip("-6", "addr", "add", "2001:db8:1::1/64", "dev", "cwol0", "nodad")
	ip("-6", "addr", "add", "2001:db8:2::1/64", "dev", "cwol0", "nodad", "noprefixroute")

	set := newPrefixSet()
	var logs logBuf
	w, err := WatchOnLinkV6("cwol0", set.put, set.del, logs.logger())
	require.NoError(t, err)
	defer w.Close()
	require.True(t, set.has("2001:db8:1::/64"), "the address's prefix route, before it returns")
	assert.False(t, set.has("2001:db8:2::/64"), "an address with no prefix route puts nothing on the link")

	eventually := func(p string, want bool, why string) {
		t.Helper()
		require.Eventually(t, func() bool { return set.has(p) == want }, 5*time.Second, 20*time.Millisecond, why)
	}
	ip("-6", "route", "add", "2001:db8:5::/64", "dev", "cwol0")
	eventually("2001:db8:5::/64", true, "an on-link route added mid-run")
	ip("-6", "route", "add", "2001:db8:6::/64", "via", "fe80::99", "dev", "cwol0")
	ip("-6", "addr", "add", "2001:db8:7::1/64", "dev", "cwol0", "nodad")
	eventually("2001:db8:7::/64", true, "an address added mid-run, through its route")
	assert.False(t, set.has("2001:db8:6::/64"), "a route through a router is not on the link")
	ip("-6", "route", "add", "2001:db8:70::/64", "via", "2001:db8:60::1", "dev", "cwol0", "onlink")
	eventually("2001:db8:60::1/128", true, "a gateway outside every prefix is a neighbour")
	assert.False(t, set.has("2001:db8:70::/64"))

	// A gateway inside the link's /64 is covered by it: not written.
	ip("-6", "route", "add", "2001:db8:71::/64", "via", "2001:db8:1::99", "dev", "cwol0")

	// A burst of route events is listed far fewer times than it has
	// events: the watch waits for the events to settle.
	before := w.listing.Load()
	var burst strings.Builder
	for i := range 20 {
		fmt.Fprintf(&burst, "route add 2001:db8:8:%x::/64 dev cwol1\n", i)
	}
	ipBatch(t, burst.String())
	time.Sleep(onLinkSettleMax + 500*time.Millisecond)
	listed := w.listing.Load() - before
	assert.GreaterOrEqual(t, listed, int64(1), "the burst is listed")
	assert.Less(t, listed, int64(10), "a burst of 20 events is not listed per event")
	assert.False(t, set.has("2001:db8:8::/64"), "another interface's route")
	ip("-6", "route", "add", "2001:db8:9::/64", "dev", "cwol0")
	eventually("2001:db8:9::/64", true, "an on-link route after another interface's")
	assert.False(t, set.has("2001:db8:1::99/128"), "a gateway inside the link's /64")

	// A route replaced onto another interface names only that one, and no
	// delete comes for the route it replaced: what it took off the link
	// leaves the set all the same.
	ip("-6", "route", "replace", "2001:db8:9::/64", "dev", "cwol1")
	eventually("2001:db8:9::/64", false, "an on-link route replaced onto another interface")
	ip("-6", "route", "replace", "2001:db8:70::/64", "via", "2001:db8:61::1", "dev", "cwol1", "onlink")
	eventually("2001:db8:60::1/128", false, "a gateway replaced by one on another interface")
	assert.False(t, set.has("2001:db8:61::1/128"))

	// Shortcuts, said once each however often they are listed again.
	ip("-6", "route", "add", "2000::/3", "dev", "cwol0")
	ip("-6", "route", "add", "default", "dev", "cwol0")
	ip("-6", "route", "add", "2001:db8:a::/64", "dev", "cwol0")
	eventually("2001:db8:a::/64", true, "an on-link route after the shortcuts")
	ip("-6", "route", "add", "2001:db8:b::/64", "dev", "cwol0")
	eventually("2001:db8:b::/64", true, "listed again")
	assert.False(t, set.has("2000::/3"), "shorter than /32 is not the link")
	assert.False(t, set.has("::/0"), "a zero-length route with no gateway is not the link")
	assert.Equal(t, 1, logs.count("prefix=2000::/3"), "said once")
	assert.Equal(t, 1, logs.count("prefix=::/0"), "said once")

	ip("-6", "route", "del", "2001:db8:5::/64", "dev", "cwol0")
	eventually("2001:db8:5::/64", false, "an on-link route removed mid-run")
	ip("-6", "addr", "del", "2001:db8:1::1/64", "dev", "cwol0")
	eventually("2001:db8:1::/64", false, "an address removed mid-run, with its route")
	eventually("2001:db8:1::99/128", true, "a gateway whose /64 is gone")
	for _, p := range set.all() {
		assert.False(t, netip.MustParsePrefix("fe80::/10").Contains(p.Addr()), "link-local left out: %s", p)
	}
}

// The uplink's interfaces are the TC interface and its masters: a port's
// bridge holds the address, so its routes are the link's.
func TestWatchOnLinkV6Bridged(t *testing.T) {
	onLinkNetns(t)
	if out, err := exec.Command("ip", "link", "add", "cwbr0", "type", "bridge").CombinedOutput(); err != nil {
		testenv.SkipUnlessStrict(t, "no bridge support: %v: %s", err, out)
	}
	tap := addTunTap(t, "cwol0", nil, unix.IFF_TAP)
	defer tap.Close()
	ipCmd(t, "link", "set", "cwol0", "master", "cwbr0")
	ipCmd(t, "link", "set", "cwbr0", "up")
	ipCmd(t, "-6", "addr", "add", "2001:db8:b::1/64", "dev", "cwbr0", "nodad")

	set := newPrefixSet()
	var logs logBuf
	w, err := WatchOnLinkV6("cwol0", set.put, set.del, logs.logger())
	require.NoError(t, err)
	defer w.Close()
	assert.True(t, set.has("2001:db8:b::/64"), "the bridge's prefix route")
	ipCmd(t, "-6", "route", "add", "2001:db8:c::/64", "dev", "cwbr0")
	require.Eventually(t, func() bool { return set.has("2001:db8:c::/64") }, 5*time.Second, 20*time.Millisecond,
		"a route added on the bridge mid-run")
}

// A write that fails is made again with no further route event, once it
// stops failing.
func TestWatchOnLinkV6Retries(t *testing.T) {
	withOnLinkTiming(t, onLinkSettle, onLinkSettleMax, 200*time.Millisecond)
	onLinkNetns(t)
	tap := addTunTap(t, "cwol0", nil, unix.IFF_TAP)
	defer tap.Close()
	ipCmd(t, "-6", "addr", "add", "2001:db8:1::1/64", "dev", "cwol0", "nodad")

	set := newPrefixSet()
	set.setFail("2001:db8:1::/64", true)
	var logs logBuf
	w, err := WatchOnLinkV6("cwol0", set.put, set.del, logs.logger())
	require.NoError(t, err, "a failing write does not fail the start")
	defer w.Close()
	require.False(t, set.has("2001:db8:1::/64"))
	assert.Equal(t, 1, logs.count("Cannot keep the IPv6 on-link destinations current"))
	assert.Zero(t, logs.count("No IPv6 on-link destinations"), "not empty: the write failed")
	before, start := w.listing.Load(), time.Now()
	time.Sleep(time.Second)
	retries := w.listing.Load() - before
	assert.LessOrEqual(t, retries, int64(time.Since(start)/onLinkRetry)+3, "a retry every onLinkRetry, not a spin")
	assert.Equal(t, 1, logs.count("Cannot keep the IPv6 on-link destinations current"), "once for the spell")
	set.setFail("2001:db8:1::/64", false)
	require.Eventually(t, func() bool { return set.has("2001:db8:1::/64") }, 5*time.Second, 20*time.Millisecond,
		"made on the retry")
}

// failOneDump makes the next listing after arm() fail once, and reports
// the socket of the failed listing and of the latest.
func failOneDump(t *testing.T) (arm func(), conns func() (failed, last *netlink.Conn)) {
	t.Helper()
	var (
		failNext   atomic.Bool
		mu         sync.Mutex
		fail, prev *netlink.Conn
	)
	saved := onLinkDump
	onLinkDump = func(c *netlink.Conn) ([]netlink.Message, error) {
		mu.Lock()
		defer mu.Unlock()
		prev = c
		if failNext.Swap(false) {
			fail = c
			return nil, errors.New("reply cut short")
		}
		return saved(c)
	}
	t.Cleanup(func() { onLinkDump = saved })
	return func() { failNext.Store(true) }, func() (*netlink.Conn, *netlink.Conn) {
		mu.Lock()
		defer mu.Unlock()
		return fail, prev
	}
}

// A listing that fails redials its socket: the retry lists through a fresh
// one, and writes.
func TestWatchOnLinkV6Redials(t *testing.T) {
	withOnLinkTiming(t, onLinkSettle, onLinkSettleMax, 200*time.Millisecond)
	arm, conns := failOneDump(t)
	onLinkNetns(t)
	tap := addTunTap(t, "cwol0", nil, unix.IFF_TAP)
	defer tap.Close()

	set := newPrefixSet()
	var logs logBuf
	w, err := WatchOnLinkV6("cwol0", set.put, set.del, logs.logger())
	require.NoError(t, err)
	defer w.Close()
	arm()
	ipCmd(t, "-6", "route", "add", "2001:db8:5::/64", "dev", "cwol0")
	require.Eventually(t, func() bool { return set.has("2001:db8:5::/64") }, 5*time.Second, 20*time.Millisecond,
		"listed on the retry")
	assert.Equal(t, 1, logs.count("Cannot keep the IPv6 on-link destinations current"))
	failed, last := conns()
	require.NotNil(t, failed)
	assert.NotSame(t, failed, last, "the retry lists through a fresh socket")
}

// Without a hold on the namespace the watch still starts and writes, and a
// failed listing keeps its socket, retried as any failure.
func TestWatchOnLinkV6NoNamespaceHandle(t *testing.T) {
	withOnLinkTiming(t, onLinkSettle, onLinkSettleMax, 200*time.Millisecond)
	savedPath := onLinkNetnsPath
	onLinkNetnsPath = func() string { return "/nonexistent/ns/net" }
	t.Cleanup(func() { onLinkNetnsPath = savedPath })
	arm, conns := failOneDump(t)
	onLinkNetns(t)
	tap := addTunTap(t, "cwol0", nil, unix.IFF_TAP)
	defer tap.Close()
	ipCmd(t, "-6", "addr", "add", "2001:db8:1::1/64", "dev", "cwol0", "nodad")

	set := newPrefixSet()
	var logs logBuf
	w, err := WatchOnLinkV6("cwol0", set.put, set.del, logs.logger())
	require.NoError(t, err, "the namespace handle is not needed to start")
	defer w.Close()
	require.True(t, set.has("2001:db8:1::/64"), "the set is written")
	arm()
	ipCmd(t, "-6", "route", "add", "2001:db8:5::/64", "dev", "cwol0")
	require.Eventually(t, func() bool { return set.has("2001:db8:5::/64") }, 5*time.Second, 20*time.Millisecond,
		"listed on the retry")
	failed, last := conns()
	require.NotNil(t, failed)
	assert.Same(t, failed, last, "no handle, no redial: the same socket")
}

// One change reaches the set at once, not after the settle; a change that
// comes during the settle, after the listing the first made, is listed
// once the events are quiet.
func TestWatchOnLinkV6ListsAtOnce(t *testing.T) {
	withOnLinkTiming(t, time.Second, 5*time.Second, onLinkRetry)
	onLinkNetns(t)
	tap := addTunTap(t, "cwol0", nil, unix.IFF_TAP)
	defer tap.Close()
	other := addTunTap(t, "cwol1", nil, unix.IFF_TAP)
	defer other.Close()
	set := newPrefixSet()
	var logs logBuf
	w, err := WatchOnLinkV6("cwol0", set.put, set.del, logs.logger())
	require.NoError(t, err)
	defer w.Close()

	ipCmd(t, "-6", "route", "add", "2001:db8:e::/64", "dev", "cwol0")
	require.Eventually(t, func() bool { return set.has("2001:db8:e::/64") }, 400*time.Millisecond, 10*time.Millisecond,
		"listed at once, well inside the 1 s settle")
	time.Sleep(1500 * time.Millisecond) // that settle ends

	ipCmd(t, "-6", "route", "add", "2001:db8:8::/64", "dev", "cwol1")
	time.Sleep(100 * time.Millisecond)
	ipCmd(t, "-6", "route", "add", "2001:db8:f::/64", "dev", "cwol0")
	require.Eventually(t, func() bool { return set.has("2001:db8:f::/64") }, 4*time.Second, 20*time.Millisecond,
		"a change during the settle is listed after it")
}

// Constant route churn on another interface still lets a change of the
// link through, within the settle's cap, and costs a bounded number of
// listings.
func TestWatchOnLinkV6Churn(t *testing.T) {
	onLinkNetns(t)
	tap := addTunTap(t, "cwol0", nil, unix.IFF_TAP)
	defer tap.Close()
	other := addTunTap(t, "cwol1", nil, unix.IFF_TAP)
	defer other.Close()
	set := newPrefixSet()
	var logs logBuf
	w, err := WatchOnLinkV6("cwol0", set.put, set.del, logs.logger())
	require.NoError(t, err)
	defer w.Close()

	// One ip, started in this namespace, fed a route every 30 ms.
	cmd := exec.Command("ip", "-batch", "-")
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	before, start := w.listing.Load(), time.Now()
	var added, seen time.Time
	for i := 0; time.Since(start) < 4*time.Second; i++ {
		_, err := fmt.Fprintf(stdin, "route add 2001:db8:8:%x::/64 dev cwol1\n", i)
		require.NoError(t, err)
		if added.IsZero() && time.Since(start) > time.Second {
			_, err := fmt.Fprintf(stdin, "route add 2001:db8:d::/64 dev cwol0\n")
			require.NoError(t, err)
			added = time.Now()
		}
		if !added.IsZero() && seen.IsZero() && set.has("2001:db8:d::/64") {
			seen = time.Now()
		}
		time.Sleep(30 * time.Millisecond)
	}
	require.NoError(t, stdin.Close())
	require.NoError(t, cmd.Wait())
	elapsed := time.Since(start)
	require.False(t, seen.IsZero(), "the link's route is in the set before the churn ends")
	assert.Less(t, seen.Sub(added), onLinkSettleMax+time.Second, "within the settle's cap")
	listings := w.listing.Load() - before
	assert.LessOrEqual(t, listings, int64(elapsed.Seconds()*4)+2, "a few listings a second, not one per event")
}
