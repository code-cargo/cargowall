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

package events

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/code-cargo/cargowall/pkg/config"
	"github.com/code-cargo/cargowall/pkg/procfs"
)

// FirewallUpdater allows the event processor to dynamically add IPs to the firewall
// when lazy reverse DNS reveals a blocked IP belongs to an allowed hostname.
type FirewallUpdater interface {
	AddIP(ip net.IP, action config.Action, ports []config.Port) (bool, error)
}

// lookupProcessName reads the process name from /proc/<pid>/comm.
// Returns empty string if the process no longer exists or can't be read.
func lookupProcessName(pid uint32) string {
	if pid == 0 {
		return ""
	}
	return procfs.Comm(int(pid))
}

// StateMachineClient interface for sending notifications to state machines
type StateMachineClient interface {
	SendCargoWallBlockNotification(ctx context.Context, hostname, ip string, port uint32) error
}

// NotificationTracker ensures we only send one notification per unique destination
type NotificationTracker struct {
	sentDestinations sync.Map // map[string]bool for tracking unique destinations
	smClient         StateMachineClient
	logger           *slog.Logger
}

// NewNotificationTracker creates a new notification tracker
func NewNotificationTracker(smClient StateMachineClient, logger *slog.Logger) *NotificationTracker {
	return &NotificationTracker{
		smClient: smClient,
		logger:   logger,
	}
}

// SendNotification sends a block notification for each unique destination
func (n *NotificationTracker) SendNotification(hostname, ip string, port uint16) {
	// Create a unique key for this destination
	// Use hostname if available, otherwise use IP
	destination := hostname
	if destination == "" {
		destination = ip
	}
	key := fmt.Sprintf("%s:%d", destination, port)

	// Check if we've already sent a notification for this destination
	if _, alreadySent := n.sentDestinations.LoadOrStore(key, true); !alreadySent {
		// This is the first time we're seeing this destination, send notification
		ctx := context.Background()
		if err := n.smClient.SendCargoWallBlockNotification(ctx, hostname, ip, uint32(port)); err != nil {
			n.logger.Error("Failed to send CargoWall block notification",
				"hostname", hostname,
				"ip", ip,
				"port", port,
				"error", err)
			// Remove from map on error so we can retry
			n.sentDestinations.Delete(key)
		} else {
			n.logger.Info("CargoWall block notification sent for unique destination",
				"hostname", hostname,
				"ip", ip,
				"port", port,
				"key", key)
		}
	} else {
		n.logger.Debug("Skipping notification (already sent for this destination)",
			"hostname", hostname,
			"ip", ip,
			"port", port,
			"key", key)
	}
}

// BpfEventFlagMidstream marks a non-SYN TCP drop: an established connection
// killed mid-stream because its destination isn't allowed. Mirrors
// EVENT_FLAG_MIDSTREAM in tcbpf.c.
const BpfEventFlagMidstream = 0x1

// BpfEventFlagStepTier marks a verdict for which the job's rules decided
// nothing and the own rules of the socket's step were asked. Mirrors
// EVENT_FLAG_STEP_TIER in tcbpf.c.
const BpfEventFlagStepTier = 0x2

// Flags for what a denied ICMPv4 packet's event says it was. Mirror
// EVENT_FLAG_ICMP* in tcbpf.c; the detail rides in SrcIp6, which an IPv4
// event leaves unused (see icmpDetailFromEvent).
const (
	BpfEventFlagICMP        = 0x4 // struct icmp_detail is in SrcIp6
	BpfEventFlagICMPRawSock = 0x8 // its socket is an AF_INET raw ICMP socket, the kernel's own ICMP socket's shape
)

// icmp_detail.quoted bits (ICMP_QUOTED* in tcbpf.c): which of the quoted
// packet's fields were read.
const (
	icmpQuoted      = 0x1 // its protocol and addresses
	icmpQuotedPorts = 0x2 // its TCP or UDP ports
)

// BpfBlockedEvent matches the struct in tcbpf.c
type BpfBlockedEvent struct {
	IpVersion   uint8
	Allowed     uint8
	IpProto     uint8  // L4 protocol (unix.IPPROTO_TCP, _UDP, _ICMP, …)
	Flags       uint8  // BpfEventFlag* bits
	SrcIp       uint32 // IPv4 (used when IpVersion == 4)
	DstIp       uint32 // IPv4 (used when IpVersion == 4)
	SrcPort     uint16
	DstPort     uint16
	SrcIp6      [16]byte // IPv6 (used when IpVersion == 6)
	DstIp6      [16]byte // IPv6 (used when IpVersion == 6)
	Timestamp   uint64
	Pid         uint32
	StepOrdinal uint32 // workflow step that created the socket (0 = untagged); see StepOrdinal* sentinels
}

// getProtocolName returns the name of an IP protocol number
func getProtocolName(proto uint8) string {
	switch proto {
	case 1:
		return "ICMP"
	case 2:
		return "IGMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 41:
		return "IPv6-in-IPv4"
	case 47:
		return "GRE"
	case 50:
		return "ESP"
	case 51:
		return "AH"
	case 58:
		return "ICMPv6"
	case 89:
		return "OSPF"
	case 103:
		return "PIM"
	case 132:
		return "SCTP"
	default:
		return fmt.Sprintf("Protocol-%d", proto)
	}
}

// IsProtocolBlock reports whether a raw event is the non-TCP/UDP protocol
// block shape, where dst_port carries the protocol number rather than a port.
// An ICMPv4 block may carry what the packet was besides, in SrcIp6 behind
// the BpfEventFlagICMP* bits (icmpDetailFromEvent); the shape is the same.
// Single source of truth for that encoding: processEvent branches on it and
// container enrichment keys its origin-record lookup off it.
func (e *BpfBlockedEvent) IsProtocolBlock() bool {
	return e.Allowed == 0 && e.SrcPort == 0 && e.DstPort < 256
}

// icmpDetailFromEvent decodes the ICMP detail cw_tc_egress wrote into an
// IPv4 protocol block's SrcIp6 (struct icmp_detail in tcbpf.c: type, code,
// quoted protocol, the quoted bits, quoted source and destination address,
// quoted source and destination port, all in network byte order). Nil when
// the event carries none.
func icmpDetailFromEvent(e *BpfBlockedEvent) *ICMPDetail {
	if e.Flags&BpfEventFlagICMP == 0 {
		return nil
	}
	if e.IpVersion == 6 {
		if e.IpProto != 58 {
			return nil
		}
		return icmp6DetailFromEvent(e)
	}
	if e.IpProto != 1 {
		return nil
	}
	b := e.SrcIp6
	d := &ICMPDetail{Type: b[0], Code: b[1], Name: icmpName(b[0], b[1])}
	if b[3]&icmpQuoted != 0 {
		q := &ICMPQuotedPacket{
			Protocol: getProtocolName(b[2]),
			SrcIP:    netip.AddrFrom4([4]byte(b[4:8])).String(),
			DstIP:    netip.AddrFrom4([4]byte(b[8:12])).String(),
		}
		if b[3]&icmpQuotedPorts != 0 {
			q.PortsRead = true
			q.SrcPort = binary.BigEndian.Uint16(b[12:14])
			q.DstPort = binary.BigEndian.Uint16(b[14:16])
		}
		d.TriggeredBy = q
	}
	return d
}

// icmp6DetailFromEvent decodes the ICMPv6 detail cw_tc_egress wrote over an
// IPv6 protocol block's SrcIp and DstIp (struct icmp6_detail in tcbpf.c:
// type, code, the quoted bits, the quoted next header, quoted source and
// destination port in network byte order). The quote's addresses aren't
// carried.
func icmp6DetailFromEvent(e *BpfBlockedEvent) *ICMPDetail {
	var b [8]byte
	binary.NativeEndian.PutUint32(b[0:4], e.SrcIp) // the struct's own bytes, as the kernel wrote them
	binary.NativeEndian.PutUint32(b[4:8], e.DstIp)
	d := &ICMPDetail{V6: true, Type: b[0], Code: b[1], Name: icmp6Name(b[0], b[1])}
	if b[2]&icmpQuoted != 0 {
		q := &ICMPQuotedPacket{Protocol: getProtocolName(b[3])}
		if b[2]&icmpQuotedPorts != 0 {
			q.PortsRead = true
			q.SrcPort = binary.BigEndian.Uint16(b[4:6])
			q.DstPort = binary.BigEndian.Uint16(b[6:8])
		}
		d.TriggeredBy = q
	}
	return d
}

// ContainerEnricher adopts container attribution onto a TC event that arrived
// with no socket identity (pid 0, ordinal 0) — the signature of a NATed
// container flow, whose socket sits behind a netns crossing the TC hook
// cannot see. Implementations join against pre-NAT origin records (see
// pkg/containers). Enrich runs on the ring-buffer reader goroutine and must
// not block.
type ContainerEnricher interface {
	Enrich(audit *AuditEvent, event *BpfBlockedEvent)
}

// processEvent handles a single blocked/allowed event from the ring buffer.
func processEvent(raw []byte, configMgr *config.Manager, notificationTracker *NotificationTracker,
	auditLogger *AuditLogger, fw FirewallUpdater, l7 L7LateRegistrar, logger *slog.Logger,
	enricher ContainerEnricher, icmpAnswers *ICMPAnswers,
) {
	if len(raw) < int(unsafe.Sizeof(BpfBlockedEvent{})) {
		return
	}
	event := (*BpfBlockedEvent)(unsafe.Pointer(&raw[0]))

	var srcIP, dstIP string

	switch event.IpVersion {
	case 6:
		srcIP = net.IP(event.SrcIp6[:]).String()
		dstIP = net.IP(event.DstIp6[:]).String()
	default:
		// IPv4 (version 4 or legacy events without version field)
		srcIP = fmt.Sprintf("%d.%d.%d.%d",
			(event.SrcIp>>24)&0xFF, (event.SrcIp>>16)&0xFF,
			(event.SrcIp>>8)&0xFF, event.SrcIp&0xFF)
		dstIP = fmt.Sprintf("%d.%d.%d.%d",
			(event.DstIp>>24)&0xFF, (event.DstIp>>16)&0xFF,
			(event.DstIp>>8)&0xFF, event.DstIp&0xFF)
	}

	// pid=0 AND ordinal=0 is the no-socket-at-TC signature (NATed container
	// flows, plus rare map_sock_pid evictions); anything with either field
	// set was attributed normally and must not be second-guessed.
	socketless := event.Pid == 0 && event.StepOrdinal == 0

	// The run's posture, read once: the record, or for an unreported ICMP
	// answer its log line, says whether the datapath dropped this packet.
	audit := configMgr.IsAuditMode()
	// What may be the kernel's ICMP answer to inbound traffic, which is not
	// a denial (ICMPAnswers.kernelAnswer), is decided after enrichment and
	// before its destination is named: no DNS-cache or reverse lookup for
	// an event that is discarded.
	var icmp *ICMPDetail
	answer := false
	if event.IsProtocolBlock() {
		icmp = icmpDetailFromEvent(event)
		answer = icmpAnswers.kernelAnswer(icmp, event.Flags, socketless)
	}

	// The base-audit → resolve → late-allow sequence is shared with the
	// cgroup hook's ReportVerdict (prepareOutcome in outcome.go), here in its
	// two steps so that enrichment can sit between them for an ICMP answer
	// candidate. TC events are never degraded: this reader already owns the
	// full preparation cost by design.
	denial := event.Allowed == 0
	out := baseOutcome(denial, audit, srcIP, dstIP, event.SrcPort, event.DstPort, event.IpProto,
		event.Pid, event.StepOrdinal)
	out.Audit.jobJudged = socketless
	enrich := func() {
		if enricher != nil && socketless {
			enricher.Enrich(&out.Audit, event)
		}
	}
	var lateAllowed bool
	var matchedRule string
	if answer {
		// Enriched first: it may still name an owner, from the origin
		// record of a host flow whose map_sock_pid entry was evicted, an
		// older record. Named only if it does.
		enrich()
		if !hasOwner(&out.Audit) {
			icmpAnswers.report(srcIP, dstIP, func() string {
				if name := configMgr.LookupHostnameByIP(dstIP); name != "" {
					return name
				}
				return dstIP
			}, !audit, icmp, logger)
			return
		}
		lateAllowed, matchedRule = resolveOutcome(&out, configMgr, fw, l7, denial, event.IpProto, event.StepOrdinal, logger)
	} else {
		// Named, then enriched, as on main: the naming gives the origin
		// reader time to insert the record of a container's first packet.
		lateAllowed, matchedRule = resolveOutcome(&out, configMgr, fw, l7, denial, event.IpProto, event.StepOrdinal, logger)
		enrich()
	}

	switch {
	case event.Allowed == 1:
		// Check if this connection was allowed by an auto-added rule.
		// Pass the event's L4 protocol so the port match is protocol-aware
		// (TCP/443 and UDP/443 rules don't conflate). Unknown protocols
		// fall back to ProtocolAll so the attribution doesn't regress for
		// non-TCP/UDP/ICMP traffic — the firewall already gated the
		// connection by the time we get here, this is just audit tagging.
		eventProto, ok := config.ProtocolFromIPProto(event.IpProto)
		if !ok {
			eventProto = config.ProtocolAll
		}
		out.Kind = OutcomeAllowed
		out.Audit.AutoAllowedType = string(configMgr.GetAutoAllowedType(dstIP, event.DstPort, eventProto, out.Audit.DstHostname))

	default:
		// Every denial converges on the shared kind selection; dst_port
		// carries the protocol number for the wire's protocol-block shape.
		applyDenialOutcome(&out, lateAllowed, matchedRule,
			event.IsProtocolBlock(), event.DstPort, getProtocolName(uint8(event.DstPort)),
			event.Flags&BpfEventFlagMidstream != 0)
		if out.Kind == OutcomeProtocolBlocked {
			out.Audit.ICMP = icmp
		}
	}

	emitOutcome(out, notificationTracker, auditLogger, logger)
}

// cnameLogAttr returns the slog key/value pair surfacing the CNAME drill-down
// chain (origin..target) for a derived-allow connection, or nil when there is no
// chain so normal connection events aren't annotated. The chain is passed as a
// []string so the live log carries the same shape as the audit/proto field
// rather than a pre-joined string.
func cnameLogAttr(chain []string) []any {
	if len(chain) == 0 {
		return nil
	}
	return []any{"cname_chain", chain}
}

// logConnEvent emits a connection event at Info. Identity and attribution
// (process, pid, step ordinal, container origin, CNAME chain) come from the
// audit record — the single source the audit stream also observes — so
// container enrichment can never make the live log and the audit log
// disagree about who owned a connection.
func logConnEvent(logger *slog.Logger, msg string, audit *AuditEvent, attrs ...any) {
	attrs = append(attrs, "process", audit.Process, "pid", audit.PID)
	if audit.StepOrdinal != 0 {
		attrs = append(attrs, "step_ordinal", audit.StepOrdinal)
	}
	if audit.ContainerOrigin {
		attrs = append(attrs, "container_origin", true, "container_id", audit.ContainerID)
	}
	logger.Info(msg, append(attrs, cnameLogAttr(audit.CNAMEChain)...)...)
}

// ProcessBlockedEvents processes blocked connection events. enricher is
// optional (nil-safe) container attribution — see ContainerEnricher.
func ProcessBlockedEvents(rd *ringbuf.Reader, configMgr *config.Manager, notificationTracker *NotificationTracker, auditLogger *AuditLogger, fw FirewallUpdater, l7 L7LateRegistrar, logger *slog.Logger, enricher ContainerEnricher, icmpAnswers *ICMPAnswers) {
	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			logger.Error("Failed to read from ring buffer", "error", err)
			continue
		}

		processEvent(record.RawSample, configMgr, notificationTracker, auditLogger, fw, l7, logger, enricher, icmpAnswers)
	}
}
