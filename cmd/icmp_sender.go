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

package cmd

import (
	"log/slog"
	"net/netip"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/code-cargo/cargowall/bpf"
	"github.com/code-cargo/cargowall/pkg/config"
	cargowallEbpf "github.com/code-cargo/cargowall/pkg/ebpf"
	"github.com/code-cargo/cargowall/pkg/events"
	"github.com/code-cargo/cargowall/pkg/network"
	"github.com/code-cargo/cargowall/pkg/podenv"
)

// loadSockObjects loads the ICMP-sender hook (bpf/sockbpf.c) onto the tcbpf
// collection's socket-owner maps; a seam for the fallback's test. Its
// rejection is logged at Debug: attachICMPSenders reports it.
var loadSockObjects = func(tc *bpf.TcBpfObjects, logger *slog.Logger, objs *bpf.SockBpfObjects) error {
	spec, err := bpf.LoadSockBpf()
	if err != nil {
		return err
	}
	shared, err := bpf.SockMapsFrom(spec, tc)
	if err != nil {
		return err
	}
	return cargowallEbpf.LoadObjectsAttempt(logger, "sockbpf", spec, ebpf.CollectionOptions{
		MapReplacements: shared,
		Programs:        ebpf.ProgramOptions{LogLevel: ebpf.LogLevelBranch | ebpf.LogLevelStats},
	}, objs, true)
}

// icmpSenders is the ping and raw socket hook, attached or not, and the
// ICMPAnswers the ring-buffer reader is given (ProcessBlockedEvents), whose
// switch it sets.
type icmpSenders struct {
	answers    *events.ICMPAnswers
	detach     func()
	onLink     *network.OnLinkWatcher // nil when the uplink's IPv6 routes could not be watched
	logger     *slog.Logger
	readerDone chan struct{} // closed when the reader runReader started returns
}

// watchOnLink is network.WatchOnLinkV6; a seam for tests.
var watchOnLink = network.WatchOnLinkV6

// startOnLink keeps cw_tc_egress's map_onlink_v6 current with what ifname's
// IPv6 routes put on its link (network.OnLinkWatcher), for neighbour
// discovery to a neighbour on the link to pass whatever the rules. Without
// it, that is judged by policy: a neighbour soliciting this host from
// outside fe80::/10 gets no advertisement unless a rule allows ICMP to it,
// and the drop is not reported. This host's resolution, by multicast,
// still works. Logged once, at Warn.
func startOnLink(tc *bpf.TcBpfObjects, ifname string, logger *slog.Logger) *network.OnLinkWatcher {
	key := func(p netip.Prefix) bpf.TcBpfOnlinkKeyV6 {
		return bpf.TcBpfOnlinkKeyV6{Prefixlen: uint32(p.Bits()), Ip: p.Addr().As16()}
	}
	w, err := watchOnLink(ifname,
		func(p netip.Prefix) error { return tc.MapOnlinkV6.Put(key(p), uint8(1)) },
		func(p netip.Prefix) error { return tc.MapOnlinkV6.Delete(key(p)) },
		logger)
	if err != nil {
		logger.Warn("Cannot watch the interface's IPv6 on-link routes: a neighbour that solicits this host "+
			"from outside fe80::/10 gets no advertisement unless a rule allows ICMP to it",
			"interface", ifname, "error", err)
		return nil
	}
	prefixes := make([]string, 0, len(w.Prefixes()))
	for _, p := range w.Prefixes() {
		prefixes = append(prefixes, p.String())
	}
	logger.Info("IPv6 on-link destinations for neighbour discovery", "interface", ifname, "prefixes", strings.Join(prefixes, ", "))
	return w
}

// runReader runs the ring-buffer reader, events.ProcessBlockedEvents given
// these and s.answers, on a goroutine of its own, for Close to wait on: it
// returns once rd is closed.
func (s *icmpSenders) runReader(rd *ringbuf.Reader, configMgr *config.Manager, notificationTracker *events.NotificationTracker,
	auditLogger *events.AuditLogger, fw events.FirewallUpdater, l7 events.L7LateRegistrar, logger *slog.Logger,
	enricher events.ContainerEnricher,
) {
	s.readerDone = make(chan struct{})
	go func() {
		defer close(s.readerDone)
		events.ProcessBlockedEvents(rd, configMgr, notificationTracker, auditLogger, fw, l7, logger, enricher, s.answers)
	}()
}

// Close waits for the reader runReader started, which its ring buffer's
// Close (deferred after this, so run before it) ends, so that no event is
// still being decided; then detaches the hook, if attached, and logs how
// many of the kernel's answers to inbound traffic went unreported as
// denials, dropped or, under an auditing policy, passed.
func (s *icmpSenders) Close() {
	if s.readerDone != nil {
		<-s.readerDone
	}
	if s.onLink != nil {
		_ = s.onLink.Close()
	}
	s.detach()
	if dropped, passed := s.answers.Unreported(); dropped+passed > 0 {
		s.logger.Info("ICMP replies to inbound traffic not reported as denials",
			"dropped", dropped, "passed_audit_mode", passed)
	}
}

// attachICMPSenders starts the uplink's IPv6 on-link watch (startOnLink),
// and records the owner of each ping and raw socket created
// from here on, beside the connect and sendmsg hooks, so a denied ICMP
// packet's event names its process. It is optional: where the kernel won't
// load or attach the hook, startup goes on exactly as without it, with one
// Info line, and the TC program and the other hooks are untouched (it is a
// collection of its own). Only where the hook sees every socket that can
// send through this TC hook (shape.RootSeesEverySocket) can a process's raw
// ICMP socket be told from the kernel's own, so only there is the kernel's
// answer to inbound traffic left unreported as a denial
// (events.ICMPAnswers.SetOwnersComplete); elsewhere owners are still
// recorded, and every denied ICMP packet is reported, as before. A socket
// opened before it attached stays unrecorded.
func attachICMPSenders(tc *bpf.TcBpfObjects, shape podenv.Shape, ifname string, logger *slog.Logger) *icmpSenders {
	s := &icmpSenders{answers: events.NewICMPAnswers(), detach: func() {}, logger: logger}
	s.onLink = startOnLink(tc, ifname, logger)
	const off = "ICMP senders will not be named: ping and raw socket owners are not recorded, " +
		"so every denied ICMP packet is reported as a block, the kernel's answers to inbound traffic included"
	var objs bpf.SockBpfObjects
	if err := loadSockObjects(tc, logger, &objs); err != nil {
		logger.Info(off, "reason", cargowallEbpf.RejectionReason(err))
		return s
	}
	l, err := link.AttachCgroup(link.CgroupOptions{
		Path:    podenv.CgroupRoot,
		Attach:  ebpf.AttachCGroupInetSockCreate,
		Program: objs.CwCgSockIcmp,
	})
	if err != nil {
		_ = objs.Close()
		logger.Info(off, "reason", err)
		return s
	}
	s.detach = func() {
		_ = l.Close()
		_ = objs.Close()
	}
	if why := shape.RootSeesEverySocket(); why != nil {
		logger.Info("ICMP senders are named, but every denied ICMP packet is reported as a block, the kernel's "+
			"answers to inbound traffic included: the hook may not see every socket that sends through this interface",
			"reason", why)
	} else {
		s.answers.SetOwnersComplete(true)
	}
	return s
}
