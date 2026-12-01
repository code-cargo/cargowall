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

// The post-verdict pipeline shared by every enforcement hook. cargowall has
// two: cw_tc_egress, whose events arrive as packets on a ring buffer
// (processEvent), and the root-cgroup hook, whose events arrive as verdict
// records in socket context (ReportVerdict). Both must produce the same
// thing — a connection outcome with a resolved hostname, CNAME attribution,
// late-allow reconciliation, an audit record, and a notification — or the
// firewall's observable behavior would depend on which hook happened to see
// a flow first. The steps live here once, and each hook feeds them.

package events

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/code-cargo/cargowall/pkg/config"
)

// resolveDestination turns a destination IP into the hostname a connection
// event should report, plus the CNAME chain it was reached through.
//
// Order matters: the DNS cache first, then a lazy PTR lookup when
// reverseDNS allows one, then forward-matching the tracked hostnames.
// Finally, if the IP was reached as the CNAME target of an allowed host, the
// origin hostname the user actually allowed (chain[0]) replaces the resolved
// name and the full chain is returned as a drill-down — so a blocked derived
// connection attributes to the origin and the late-allow check below runs
// against the origin's rule. denial says whether the event is a denial, the
// only kind a reverse-lookup retry serves.
func resolveDestination(configMgr *config.Manager, dstIP string, denial bool, logger *slog.Logger) (hostname string, cnameChain []string) {
	hostname = configMgr.LookupHostnameByIP(dstIP)
	if hostname == "" {
		logger.Debug("DNS cache miss", "ip", dstIP)
	} else {
		logger.Debug("DNS cache hit", "hostname", hostname, "ip", dstIP)
	}

	// Lazy reverse DNS for IPs not in the cache (see reverseDNSTracker). The
	// first lookup of an IP runs here, as an event's preparation always has.
	// A retry, after a failed lookup and only for a denial, runs on the
	// retry worker instead: this event is judged without a name, and the
	// name the retry finds is in the cache for the next one.
	if hostname == "" {
		switch claimed, first := reverseDNS.begin(dstIP, denial); {
		case claimed && first:
			if denial && !reverseDNS.budget.take(dstIP, logger) {
				// Past a cap (reverseDNSBudget): unnamed, with no lookup.
				reverseDNS.finish(dstIP, true)
			} else {
				hostname = lookupReverseName(reverseDNS, reverseDNSResolver, configMgr, dstIP, logger)
			}
			// If PTR failed, try forward-matching all tracked hostnames.
			if hostname == "" {
				if match := configMgr.ForwardMatchIP(dstIP); match != "" {
					hostname = match
					configMgr.UpdateDNSMapping(hostname, dstIP)
					logger.Debug("Forward DNS match resolved", "ip", dstIP, "hostname", hostname)
				}
			}
		case claimed:
			if !reverseDNSRetries.enqueue(dstIP, configMgr, logger) {
				reverseDNS.release(dstIP)
			}
		}
	}

	// CNAME attribution — see Manager.RecordCNAMEChain. For an edge IP
	// shared by several allowed origins, LookupCNAMEChain returns the most
	// recently-resolved one. Setting hostname = chain[0] is a no-op when the
	// resolved hostname already is the origin, but the chain is still
	// attached so the drill-down isn't dropped.
	if chain := configMgr.LookupCNAMEChain(dstIP); len(chain) > 0 && chain[0] != "" {
		cnameChain = chain
		hostname = chain[0]
	}
	return hostname, cnameChain
}

// isTCPOrUDP reports whether proto is one of the two port-bearing L4
// protocols cargowall reasons about. It is the shared "protocol deny?"
// discriminator for both hooks' post-verdict handling: a denied non-TCP/UDP
// protocol reports as a protocol block, and only TCP/UDP can be
// late-allowed (fw.AddIP opens BPF state for SYN/datagram retries; nothing
// else benefits). The TC path additionally decodes its wire shape with
// BpfBlockedEvent.IsProtocolBlock, which answers "did the kernel encode a
// protocol number in dst_port" — a different question about the same class.
func isTCPOrUDP(proto uint8) bool {
	return proto == unix.IPPROTO_TCP || proto == unix.IPPROTO_UDP
}

// tryLateAllow reconciles a denial against the current ruleset: if the
// destination actually resolves to an allowed hostname (e.g. a process
// bypassed the DNS proxy with a cached IP), it opens the firewall so future
// retries succeed and reports whether THIS connection should be treated as
// allowed. Without it, a denial that policy would permit never self-heals —
// which is why both hooks must run it, not just TC.
//
// A name the job's rules don't allow, or allow on other ports alone, may
// still be one the own rules of the step that made the connection allow:
// the step tier then opens it under that step's policy alone, never the
// job's (StepLateAllower), for a step bound to one (ordinal).
//
// Restricted to TCP/UDP — see isTCPOrUDP.
func tryLateAllow(configMgr *config.Manager, fw FirewallUpdater, l7 L7LateRegistrar,
	hostname, dstIP string, dstPort uint16, proto uint8, ordinal uint32, logger *slog.Logger,
) (lateAllowed bool, matchedRule string) {
	if hostname == "" || fw == nil || !isTCPOrUDP(proto) {
		return false, ""
	}
	verdict := configMgr.MatchHostnameRule(hostname)
	if !verdict.HasAllow() {
		return stepLateAllow(l7, verdict, ordinal, hostname, dstIP, dstPort, proto)
	}
	matchedRule = verdict.AllowRule
	ip := net.ParseIP(dstIP)
	// The firewall never installs the unspecified address
	// (firewall/unspecified.go), so a late allow there would open nothing.
	if ip == nil || ip.IsUnspecified() {
		return false, matchedRule
	}

	// Write the deny side first (if any) so a mixed verdict — e.g.
	// `*.compute.internal: deny 80` + `bastion: allow 22` — preserves the
	// deny on its ports even though we're opening the firewall for the allow
	// side. Order doesn't matter for correctness (per-port entries are
	// independent), but writing deny first makes the resulting BPF state
	// self-consistent if the allow write later fails.
	if verdict.HasDeny() {
		if _, denyErr := fw.AddIP(ip, config.ActionDeny, verdict.DenyPorts); denyErr != nil {
			logger.Error("Late-resolved deny add failed",
				"ip", dstIP, "hostname", hostname, "error", denyErr)
		}
	}

	changed, err := fw.AddIP(ip, config.ActionAllow, verdict.AllowPorts)
	if err != nil {
		// Surface the failure for triage — the event falls through to the
		// blocked branch (lateAllowed stays false), so absence of this log
		// plus a "Connection blocked" entry means the firewall write is the
		// proximate cause. A rule naming an unknown protocol the firewall
		// logs once itself: this runs for every blocked packet.
		if !errors.Is(err, config.ErrUnknownProtocol) {
			logger.Error("Late-resolved IP add failed",
				"ip", dstIP, "hostname", hostname, "error", err)
		}
		return false, matchedRule
	}

	ScopeAllowedIP(l7, hostname, ip, verdict.AllowPorts)
	if changed {
		// `changed` covers both "IP was new" and "IP was present but new
		// per-port entries were written" (shared-IP-different-ports case) —
		// see Firewall.AddIP contract.
		logger.Info("Late-resolved IP firewall state updated",
			"ip", dstIP, "hostname", hostname, "ports", verdict.AllowPorts)
	} else {
		// IP already in the BPF map with matching state — useful when
		// triaging "why didn't this connection succeed on retry?".
		logger.Debug("Late-resolved IP already in firewall",
			"ip", dstIP, "hostname", hostname, "ports", verdict.AllowPorts)
	}

	// Best-effort prediction of "will the retry succeed?" from this rule's
	// own ports: FirewallImpl reconciles per-port entries before the LPM
	// no-op check, so on err==nil the current rule's ports are in map_ports
	// even when the IP was already in the LPM from a different rule with
	// disjoint ports.
	//
	// For a mixed verdict (e.g. `*.foo: deny 80` + `bar: allow all` on
	// `bar.foo`), AllowPorts may be empty (all ports) while DenyPorts covers
	// the event's port. The retry on that port will still be blocked by the
	// deny side's per-port BPF entry, so it is NOT late-allowed.
	//
	// Caveat: this looks only at THIS hostname's verdict, not at other rules
	// that resolved to the same shared IP. If that IP already carries a
	// conflicting all-ports grant, the firewall's PortSpecific=0 stickiness
	// makes this rule's per-port entry inert, so the audited
	// late-allow/blocked label can diverge from the actual BPF verdict for
	// that edge. Enforcement is unaffected — this only governs the
	// audit/notification.
	allowMatches := config.DstPortAllowedByRule(dstPort, proto, verdict.AllowPorts)
	denyMatches := verdict.HasDeny() &&
		config.DstPortAllowedByRule(dstPort, proto, verdict.DenyPorts)
	if !allowMatches {
		if allowed, rule := stepLateAllow(l7, verdict, ordinal, hostname, dstIP, dstPort, proto); allowed {
			return true, rule
		}
	}
	return allowMatches && !denyMatches, matchedRule
}

// stepLateAllow is tryLateAllow's step tier (StepLateAllower), for a name
// the job's rules don't deny: they decide first, and a name they deny on
// any port is no step's.
func stepLateAllow(l7 L7LateRegistrar, verdict config.HostnameVerdict, ordinal uint32,
	hostname, dstIP string, dstPort uint16, proto uint8,
) (bool, string) {
	steps, ok := l7.(StepLateAllower)
	ip := net.ParseIP(dstIP)
	if !ok || verdict.HasDeny() || ip == nil {
		return false, ""
	}
	return steps.LateAllowStep(ordinal, hostname, ip, dstPort, proto)
}

// OutcomeKind is the POLICY outcome: what the ruleset decided about a
// connection. It alone fixes the event type, because that is what consumers
// key off (RecentBlocks, the summary pipeline, OTLP) — but it does not fix
// presentation. The same denial is a drop under enforcement and a
// would-block under audit, so how the line reads and whether a notification
// fires follow from kind AND Outcome.Enforced, and from nothing else a hook
// decides.
type OutcomeKind uint8

const (
	OutcomeAllowed OutcomeKind = iota
	OutcomeLateAllowed
	OutcomeBlocked
	// OutcomeProtocolBlocked is a denied non-TCP/UDP protocol. It carries a
	// protocol number instead of a port, which is why NotifyPort exists.
	OutcomeProtocolBlocked
	// OutcomeWouldBlock is a shadow-mode report: policy denies, nothing was
	// blocked. Never a policy outcome.
	OutcomeWouldBlock
)

// Outcome is one fully-resolved connection outcome handed to the single
// emitter. Audit carries the identity and destination the hook already
// resolved (plus MidStream / MatchedRule / AutoAllowedType where they
// apply); everything else here is what the log line and notification need.
type Outcome struct {
	Kind  OutcomeKind
	Audit AuditEvent
	// Enforced is whether this outcome is a drop that actually happened —
	// the second presentation axis, mirroring L7Record.Enforced, and the
	// gate on both the wording and the notification. False for allows, for
	// shadow would-blocks, for late-allows (the policy outcome is allow;
	// Kind carries that the first packet died), and false for EVERY denial
	// in audit mode, the run's log-only posture where both hooks pass the
	// packet and report the denial anyway. A denial that dropped nothing
	// must not read as one that did, and must not notify.
	Enforced bool
	// SrcPort renders the log's src as ip:port. Zero omits the port (a
	// protocol block has none).
	SrcPort uint16
	// DisplayHostname is the destination as reported to operators: the
	// hostname when resolved, else the bare IP.
	DisplayHostname string
	// NotifyPort is what the notification tracker dedups on — the
	// destination port, or the protocol number for a protocol block.
	NotifyPort uint16
	// ProtocolNum is logged for protocol blocks only.
	ProtocolNum uint16
}

// deniedMsg renders a denial's log line from the two axes that describe one:
// whether the datapath enforced it, and whether it took out an established
// flow. Both denial kinds share it — they differ only in the subject — so
// the wording cannot drift between a connection and a protocol denial the
// way it would if each kind inlined its own conditionals.
func deniedMsg(subject string, enforced, midStream bool) string {
	verb := "blocked"
	var qualifiers []string
	if !enforced {
		verb = "would be blocked"
		qualifiers = append(qualifiers, "audit mode")
	}
	if midStream {
		qualifiers = append(qualifiers, "mid-stream")
	}
	msg := subject + " " + verb
	if len(qualifiers) > 0 {
		msg += " (" + strings.Join(qualifiers, ", ") + ")"
	}
	return msg
}

// emitOutcome is the single place a connection outcome becomes observable:
// it stamps the event type, writes the log line, records the audit event,
// and fires the notification. Both enforcement hooks funnel through it, so
// TC and the cgroup hook cannot drift in how they report the same outcome —
// which they had begun to do (mid-stream, protocol-block typing, log src
// formatting) when each owned its own fan-out.
//
// It is a function of the Outcome it is handed and nothing else: the two
// facts presentation needs — the policy outcome and whether the datapath
// enforced it — are both resolved by then (see prepareOutcome), so the
// emitter never reaches back out for live run state.
func emitOutcome(o Outcome, notificationTracker *NotificationTracker,
	auditLogger *AuditLogger, logger *slog.Logger,
) {
	audit := o.Audit
	src := audit.SrcIP
	if o.SrcPort != 0 {
		src = fmt.Sprintf("%s:%d", audit.SrcIP, o.SrcPort)
	}
	attrs := []any{"src", src, "dst", o.DisplayHostname, "dst_ip", audit.DstIP}

	// Only a REAL drop notifies — the notification client reaches the SaaS
	// state machine, which has no audit posture and would raise a block that
	// never happened. Would-blocks (audit mode, cgroup shadow) and
	// late-allows are telemetry and stop at the audit record, the same
	// policy ReportL7 states. One gate for every kind: Enforced is already
	// false for each of them.
	notify := o.Enforced

	var msg string

	switch o.Kind {
	case OutcomeAllowed:
		audit.EventType = EventConnectionAllowed
		msg = "Connection allowed"
		attrs = append(attrs, "dst_port", audit.DstPort)

	case OutcomeLateAllowed:
		// The policy outcome is allow (the retry will succeed), which is why
		// applyDenialOutcome cleared Enforced: no block notification.
		// MatchedRule is the rule's Value (pattern string for glob rules) —
		// distinct from DisplayHostname, which is the reported destination.
		audit.EventType = EventConnectionLateAllowed
		msg = "Connection late-allowed"
		attrs = append(attrs, "dst_port", audit.DstPort, "matched_rule", audit.MatchedRule)

	case OutcomeProtocolBlocked:
		audit.EventType = EventProtocolBlocked
		audit.DstPort = 0 // the wire field carried a protocol number, not a port
		msg = deniedMsg("Protocol", o.Enforced, false)
		attrs = append(attrs, "protocol", audit.Protocol, "protocol_num", o.ProtocolNum)
		attrs = append(attrs, icmpLogAttrs(audit.ICMP)...)

	case OutcomeWouldBlock:
		// Explicit flags: LogEvent skips normalization for this type, so no
		// consumer can read it as a block that happened.
		audit.EventType = EventCgroupWouldBlock
		audit.WouldDeny = true
		audit.Blocked = false
		msg = "Connection would be blocked (cgroup shadow mode)"
		attrs = append(attrs, "dst_port", audit.DstPort)

	default: // OutcomeBlocked
		// Mid-stream means an established connection was killed because its
		// destination isn't allowed — surfaced distinctly so operators can
		// tell a killed connection from a refused new one. It stays
		// EventConnectionBlocked (with MidStream set) so the RecentBlocks
		// reconciler, summary pipeline, and OTLP mapping treat it like any
		// other block.
		audit.EventType = EventConnectionBlocked
		msg = deniedMsg("Connection", o.Enforced, audit.MidStream)
		attrs = append(attrs, "dst_port", audit.DstPort)
	}

	logConnEvent(logger, msg, &audit, attrs...)

	if auditLogger != nil {
		if err := auditLogger.LogEvent(audit); err != nil {
			logger.Error("Failed to write audit log", "error", err)
		}
	}
	if notify && notificationTracker != nil {
		notificationTracker.SendNotification(audit.DstHostname, audit.DstIP, o.NotifyPort)
	}
}

// applyDenialOutcome stamps the denial kinds both hooks share — protocol
// block, late-allowed, blocked(+mid-stream) — onto out. The hooks
// pre-branch only what is genuinely theirs (TC: allowed; cgroup: shadow
// would-block); every denial converges here so the next flag lands in one
// switch instead of two parallel ones that drift (mid-stream nearly did).
// protocolNum/protocolName differ by wire format — TC carries the protocol
// number in dst_port — so the caller supplies them. protocolBlock must be
// checked first (TC's historical order): the two conditions are NOT
// mutually exclusive — a denied non-first UDP fragment (SrcPort=0,
// DstPort=0, IpProto=UDP) satisfies both the protocol-block wire shape and
// tryLateAllow's TCP/UDP gate, and it must keep reporting as a protocol
// block.
func applyDenialOutcome(out *Outcome, lateAllowed bool, matchedRule string,
	protocolBlock bool, protocolNum uint16, protocolName string, midStream bool,
) {
	switch {
	case protocolBlock:
		out.Kind = OutcomeProtocolBlocked
		out.SrcPort = 0
		out.ProtocolNum = protocolNum
		out.NotifyPort = protocolNum
		out.Audit.Protocol = protocolName
	case lateAllowed:
		out.Kind = OutcomeLateAllowed
		out.Audit.MatchedRule = matchedRule
		// The packet did die under enforcement, but the policy outcome is
		// allow and the retry will succeed — Kind already carries that, so
		// nothing here should present as a drop or notify. Clearing the
		// presentation bit here is what lets the emitter gate the
		// notification once, above its switch, instead of per denial kind.
		out.Enforced = false
	default:
		out.Kind = OutcomeBlocked
		out.Audit.MidStream = midStream
	}
}

// prepareOutcome runs the post-verdict preparation shared by both hooks:
// destination resolution, late-allow reconciliation, and the base Outcome
// with its audit record. Each hook then adds only what is genuinely its own
// — identity enrichment/decoration and kind selection. Kept as one function
// so the two preparation paths cannot drift the way the two emission paths
// once did (see emitOutcome).
//
// denial gates tryLateAllow: allowed TC events and shadow-mode would-blocks
// must never open the firewall. degraded bounds the whole preparation for a
// saturated reporting pipeline: no DNS-cache/PTR resolution and no firewall
// writes — the audit record goes out with the bare IP, because it is the
// one artifact an enforced drop must never lose.
//
// denial and audit are where Outcome.Enforced comes from. audit is the
// run's posture, which the caller reads once per event and passes in, so
// that anything else it decides on the posture agrees with the record: in
// audit mode both datapaths pass the packet and report the denial anyway
// (tcbpf.c's check_audit_or_block, originbpf.c's verdict_action), so a
// denial there enforced nothing. config.Manager is that posture's single
// authority — the same value seeds the BPF audit map
// at startup and on every reload, and the DNS proxy reads it for its own
// would-block wording. The cgroup hook's denial is already the datapath
// fact (verdict_label only labels a Block under enforce && !audit, and
// origin.insert drops the would-blocks so TC is the single reporter), so
// the posture term is redundant there and wrong nowhere.
//
// One audit record underlies every outcome branch and every observable
// channel: the caller stamps its event type and type-specific fields onto
// this base, emitOutcome hands it to LogEvent and logs through
// logConnEvent, which reads identity from the same struct — so enrichment
// can never produce a log line that disagrees with the audit stream. (The
// process name is looked up from /proc since bpf_get_current_comm is
// unavailable in TC programs.)
func prepareOutcome(configMgr *config.Manager, fw FirewallUpdater, l7 L7LateRegistrar, logger *slog.Logger,
	denial, degraded, audit bool, srcIP, dstIP string, srcPort, dstPort uint16, proto uint8,
	pid, ordinal uint32,
) (out Outcome, lateAllowed bool, matchedRule string) {
	out = baseOutcome(denial, audit, srcIP, dstIP, srcPort, dstPort, proto, pid, ordinal)
	if !degraded {
		lateAllowed, matchedRule = resolveOutcome(&out, configMgr, fw, l7, denial, proto, ordinal, logger)
	}
	return out, lateAllowed, matchedRule
}

// baseOutcome is prepareOutcome's record before its destination is named:
// the addresses, ports and identity the event carried, and whether the
// datapath enforced a denial.
func baseOutcome(denial, audit bool, srcIP, dstIP string, srcPort, dstPort uint16, proto uint8,
	pid, ordinal uint32,
) Outcome {
	return Outcome{
		Audit: AuditEvent{
			SrcIP:       srcIP,
			DstIP:       dstIP,
			DstPort:     dstPort,
			Protocol:    getProtocolName(proto),
			Process:     lookupProcessName(pid),
			PID:         pid,
			StepOrdinal: ordinal,
		},
		SrcPort:         srcPort,
		DisplayHostname: dstIP,
		NotifyPort:      dstPort,
		Enforced:        denial && !audit,
	}
}

// resolveOutcome is prepareOutcome's naming step: the destination's name
// from the DNS cache or a reverse lookup, and for a denial the late-allow
// reconciliation, onto out.
func resolveOutcome(out *Outcome, configMgr *config.Manager, fw FirewallUpdater, l7 L7LateRegistrar,
	denial bool, proto uint8, ordinal uint32, logger *slog.Logger,
) (lateAllowed bool, matchedRule string) {
	dstIP := out.Audit.DstIP
	hostname, cnameChain := resolveDestination(configMgr, dstIP, denial, logger)
	if denial {
		lateAllowed, matchedRule = tryLateAllow(configMgr, fw, l7, hostname, dstIP,
			out.Audit.DstPort, proto, ordinal, logger)
	}
	out.Audit.DstHostname, out.Audit.CNAMEChain = hostname, cnameChain
	if hostname != "" {
		out.DisplayHostname = hostname
	}
	return lateAllowed, matchedRule
}

// fromContainer reports whether rec's socket is a container's, by the
// identity its decoration attaches.
func fromContainer(rec VerdictRecord) bool {
	if rec.Decorate == nil {
		return false
	}
	var probe AuditEvent
	rec.Decorate(&probe)
	return probe.ContainerID != "" || probe.ContainerOrigin
}

// withoutStepTier is an L7 registrar with its step tier hidden, for a
// verdict not from a socket of cargowall's own namespace (its source isn't
// one of hostAddrs), or from a container the tracker classifies: the hook
// judges such a socket by its step's policy, but where its packets aren't
// stamped (an unattached bridge port, before the attach, a daemon's bridges
// in another namespace, a nested namespace, a runtime nothing watches) TC
// judges them as the job's, so the step's rules opening the address need
// not let its retry through. Its block stays reported as one, which is the
// safe way round.
type withoutStepTier struct{ L7LateRegistrar }

// VerdictRecord is one policy outcome reported by a hook that adjudicates in
// socket context rather than from a packet at TC — today, the root-cgroup
// egress hook. Addresses are already resolved to strings by the producer,
// which knows the address family.
type VerdictRecord struct {
	SrcIP   string
	DstIP   string
	SrcPort uint16
	DstPort uint16
	Proto   uint8

	PID         uint32
	StepOrdinal uint32

	// Dropped separates an enforced drop from a shadow-mode would-block.
	// A would-block is telemetry: nothing was blocked, so it must never be
	// reported as a policy outcome. Enforce-mode would-blocks (audit
	// posture) never reach this sink at all — the passed-through packet is
	// TC's to report; see origin.insert's one-reporter-per-packet rule.
	Dropped bool

	// MidStream marks a denial of an established flow rather than a
	// connection attempt — the hook re-adjudicates every packet, so an
	// allowlist change can kill a live connection here exactly as at TC.
	MidStream bool

	// Degraded means the reporting pipeline was saturated and this record
	// is being delivered on a path that must stay bounded: ReportVerdict
	// skips hostname resolution, late-allow reconciliation, and the
	// notification, and writes only the audit record — the one artifact an
	// enforced drop must never lose.
	Degraded bool

	// Decorate optionally adds identity the reporting hook cannot know —
	// container id and origin, supplied by pkg/containers. Nil when no
	// decorator is wired.
	Decorate func(*AuditEvent)
}

// ReportVerdict turns a hook verdict into a connection outcome, through the
// same post-verdict steps as a TC event: hostname and CNAME resolution,
// late-allow reconciliation, the audit record, and the block notification.
//
// This is the only event source for traffic the cgroup hook drops — such a
// packet dies at ip_finish_output, before the TC qdisc, so cw_tc_egress never
// sees it and there is nothing to join against. That is exactly why it must
// not be a thinner path: a denial reported here has to self-heal via
// late-allow and carry a hostname just like any other.
func ReportVerdict(rec VerdictRecord, configMgr *config.Manager, notificationTracker *NotificationTracker,
	auditLogger *AuditLogger, fw FirewallUpdater, l7 L7LateRegistrar, logger *slog.Logger,
) {
	// Only a real drop is a denial here. Would-blocks are hypothetical and
	// must not open the firewall — in shadow mode TC's own verdict still
	// governs the flow, and enforce-mode would-blocks never reach this sink
	// (TC reports them; see origin.insert). Degraded records ride the SAME
	// pipeline with the slow work flagged off (see prepareOutcome) rather
	// than a parallel construction that could drift from it.
	denial := rec.Dropped
	// A drop the step tier may not answer for, now or in a later re-report:
	// not from a socket of cargowall's own namespace (its source isn't one
	// of hostAddrs), or from a container the tracker classifies (see
	// withoutStepTier). The late-allow here doesn't ask it, and the mark
	// keeps its block out of a step tier's takes (RecentBlocks). A degraded
	// record is marked too, the snapshot being local and bounded, but skips
	// the decoration probe, as it skips the late-allow: the decoration
	// below marks a container's block all the same.
	jobJudged := denial && (!hostAddrs.has(rec.SrcIP) || (!rec.Degraded && fromContainer(rec)))
	if l7 != nil && jobJudged {
		l7 = withoutStepTier{l7}
	}
	out, lateAllowed, matchedRule := prepareOutcome(configMgr, fw, l7, logger,
		denial, rec.Degraded, configMgr.IsAuditMode(), rec.SrcIP, rec.DstIP, rec.SrcPort, rec.DstPort, rec.Proto,
		rec.PID, rec.StepOrdinal)

	if rec.Decorate != nil {
		rec.Decorate(&out.Audit)
	}
	out.Audit.jobJudged = jobJudged

	if rec.Degraded {
		// The notification client reaches the SaaS backend — unbounded
		// network work the degraded contract forbids. Everything else below
		// is the ordinary path: lateAllowed is necessarily false (skipped in
		// preparation), so a degraded Block selects OutcomeBlocked or
		// OutcomeProtocolBlocked exactly as a full one would.
		notificationTracker = nil
	}

	if !denial {
		out.Kind = OutcomeWouldBlock
		// A would-block keeps the mid-stream flag: shadow mode exists to
		// predict what enforcement would do, and "would kill an established
		// flow" is precisely the datum an operator weighs before flipping
		// --container-egress=enforce. TC's audit-mode would-denies carry it too.
		out.Audit.MidStream = rec.MidStream
	} else {
		// A denied non-TCP/UDP protocol reports in the same shape TC gives
		// it (the hook emits ports 0 for these, so the protocol number is
		// the notification/dedup key), and mid-stream marks a real denial,
		// never a late-allow.
		applyDenialOutcome(&out, lateAllowed, matchedRule,
			!isTCPOrUDP(rec.Proto), uint16(rec.Proto), getProtocolName(rec.Proto), rec.MidStream)
	}

	emitOutcome(out, notificationTracker, auditLogger, logger)
}
