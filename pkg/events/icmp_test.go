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
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/code-cargo/cargowall/pkg/config"
)

// icmpEvent is a denied ICMPv4 event to 34.254.26.219 as cw_tc_egress
// writes it, with detail (the icmp_detail bytes, behind flags) in SrcIp6.
func icmpEvent(flags uint8, detail [16]byte) BpfBlockedEvent {
	return BpfBlockedEvent{
		IpVersion: 4,
		IpProto:   unix.IPPROTO_ICMP,
		Flags:     flags,
		SrcIp:     ipv4ToUint32("10.1.0.118"),
		DstIp:     ipv4ToUint32("34.254.26.219"),
		DstPort:   unix.IPPROTO_ICMP,
		SrcIp6:    detail,
		Pid:       4242,
	}
}

// portUnreachable is type 3 code 3 answering UDP 34.254.26.219:41641 ->
// 10.1.0.118:5353, in icmp_detail's layout.
var portUnreachable = [16]byte{3, 3, unix.IPPROTO_UDP, icmpQuoted | icmpQuotedPorts, 34, 254, 26, 219, 10, 1, 0, 118, 0xa2, 0xa9, 0x14, 0xe9}

// allQuoted is an event with detail: what of the quote was read is in the detail's own bits.
const allQuoted = BpfEventFlagICMP

func TestICMPDetailFromEvent(t *testing.T) {
	t.Run("an error with the packet it answers", func(t *testing.T) {
		ev := icmpEvent(allQuoted, portUnreachable)
		assert.Equal(t, &ICMPDetail{Type: 3, Code: 3, Name: "port-unreachable", TriggeredBy: &ICMPQuotedPacket{
			Protocol: "UDP", SrcIP: "34.254.26.219", DstIP: "10.1.0.118", PortsRead: true, SrcPort: 41641, DstPort: 5353,
		}}, icmpDetailFromEvent(&ev))
	})
	t.Run("a quoted packet without ports", func(t *testing.T) {
		addrsOnly := portUnreachable
		addrsOnly[3] = icmpQuoted
		ev := icmpEvent(BpfEventFlagICMP, addrsOnly)
		q := icmpDetailFromEvent(&ev).TriggeredBy
		require.NotNil(t, q)
		assert.Zero(t, q.SrcPort)
		assert.Zero(t, q.DstPort)
		assert.False(t, q.PortsRead)
		assert.Equal(t, "UDP 34.254.26.219 -> 10.1.0.118", q.String())
	})
	t.Run("ports read as 0 stay ports", func(t *testing.T) {
		zero := portUnreachable
		copy(zero[12:16], []byte{0, 0, 0, 0})
		ev := icmpEvent(allQuoted, zero)
		q := icmpDetailFromEvent(&ev).TriggeredBy
		require.True(t, q.PortsRead)
		assert.Equal(t, "UDP 34.254.26.219:0 -> 10.1.0.118:0", q.String())
		b, err := json.Marshal(q)
		require.NoError(t, err)
		assert.Contains(t, string(b), `"ports_read":true,"src_port":0,"dst_port":0`, "the log and the JSON agree")
	})
	t.Run("an echo reply is detail, told from none by the flag", func(t *testing.T) {
		ev := icmpEvent(BpfEventFlagICMP, [16]byte{})
		assert.Equal(t, &ICMPDetail{Type: 0, Code: 0, Name: "echo-reply"}, icmpDetailFromEvent(&ev))
		ev = icmpEvent(0, [16]byte{})
		assert.Nil(t, icmpDetailFromEvent(&ev))
	})
	t.Run("never on an IPv6 or non-ICMP event", func(t *testing.T) {
		ev := icmpEvent(allQuoted, portUnreachable)
		ev.IpVersion = 6
		assert.Nil(t, icmpDetailFromEvent(&ev))
		ev = icmpEvent(allQuoted, portUnreachable)
		ev.IpProto = unix.IPPROTO_GRE
		assert.Nil(t, icmpDetailFromEvent(&ev))
	})
}

func TestBpfEventICMPFlagsMatchTcSource(t *testing.T) {
	assertFlagsMatchTcSource(t, map[string]uint64{
		"EVENT_FLAG_ICMP":          BpfEventFlagICMP,
		"ICMP_QUOTED":              icmpQuoted,
		"ICMP_QUOTED_PORTS":        icmpQuotedPorts,
		"EVENT_FLAG_ICMP_RAW_SOCK": BpfEventFlagICMPRawSock,
	})
}

// The error types cw_tc_egress reads a quote for (icmp_is_error in tcbpf.c)
// are the ones ClassifyICMP calls errors: a type in one list and not the
// other would demote a packet the kernel read no quote for, or the reverse.
func TestICMPErrorTypesMatchTcSource(t *testing.T) {
	src, err := os.ReadFile("../../bpf/tcbpf.c")
	require.NoError(t, err)
	body := regexp.MustCompile(`(?s)static __always_inline int icmp_is_error\(__u8 type\) \{(.*?)\n\}`).FindSubmatch(src)
	require.NotNil(t, body, "tcbpf.c must define icmp_is_error")
	var inC []uint8
	for _, m := range regexp.MustCompile(`type == (ICMP_[A-Z_]+)`).FindAllSubmatch(body[1], -1) {
		def := regexp.MustCompile(`(?m)^#define ` + string(m[1]) + `\s+(\d+)\b`).FindSubmatch(src)
		require.NotNil(t, def, "tcbpf.c must #define %s", m[1])
		n, err := strconv.ParseUint(string(def[1]), 10, 8)
		require.NoError(t, err)
		inC = append(inC, uint8(n))
	}
	var inGo []uint8
	for typ := range 256 {
		if ClassifyICMP(uint8(typ)) == ICMPError {
			inGo = append(inGo, uint8(typ))
		}
	}
	slices.Sort(inC)
	assert.Equal(t, inGo, inC)
}

func TestClassifyICMP(t *testing.T) {
	for typ, want := range map[uint8]ICMPKind{
		0: ICMPReply, 3: ICMPError, 4: ICMPError, 5: ICMPError, 8: ICMPRequest, 9: ICMPOther, 10: ICMPRequest,
		11: ICMPError, 12: ICMPError, 13: ICMPRequest, 14: ICMPReply, 15: ICMPRequest, 16: ICMPReply,
		17: ICMPRequest, 18: ICMPReply, 42: ICMPRequest, 43: ICMPReply, 44: ICMPOther, 255: ICMPOther,
	} {
		assert.Equal(t, want, ClassifyICMP(typ), "type %d", typ)
	}
	assert.Equal(t, "error", ICMPError.String())
}

func TestICMPName(t *testing.T) {
	assert.Equal(t, "echo-request", icmpName(8, 0))
	assert.Equal(t, "echo-reply", icmpName(0, 0))
	assert.Equal(t, "port-unreachable", icmpName(3, 3))
	assert.Equal(t, "destination-unreachable", icmpName(3, 15))
	assert.Equal(t, "time-exceeded", icmpName(11, 0))
	assert.Equal(t, "extended-echo-request", icmpName(42, 0))
	assert.Equal(t, "type-44", icmpName(44, 0))
}

func TestICMPDetailSummary(t *testing.T) {
	var none *ICMPDetail
	assert.Empty(t, none.Summary())
	assert.Equal(t, "echo-request", (&ICMPDetail{Type: 8, Name: "echo-request"}).Summary())
	ev := icmpEvent(allQuoted, portUnreachable)
	assert.Equal(t, "port-unreachable answering UDP", icmpDetailFromEvent(&ev).Summary())
}

// icmpRun is what processEvent made of one event: the log, the audit
// records and the notifications.
type icmpRun struct {
	log      string
	audits   []AuditEvent
	notified []mockSMCall
	answers  *ICMPAnswers
}

// processICMP runs events through processEvent under a deny-all policy, in
// enforce or audit mode, with a fresh ICMPAnswers whose owners are complete
// (the hook attached where it sees every socket) or not.
func processICMP(t *testing.T, audit, hook bool, evs ...BpfBlockedEvent) icmpRun {
	t.Helper()
	return processICMPEnriched(t, audit, hook, nil, evs...)
}

// ownerEnricher stands in for container enrichment that restores a host
// flow's evicted owner from its origin record.
type ownerEnricher struct{ pid uint32 }

func (e ownerEnricher) Enrich(a *AuditEvent, _ *BpfBlockedEvent) { a.PID = e.pid }

// processICMPEnriched is processICMP with container enrichment.
func processICMPEnriched(t *testing.T, audit, hook bool, enricher ContainerEnricher, evs ...BpfBlockedEvent) icmpRun {
	t.Helper()
	answers := NewICMPAnswers()
	answers.SetOwnersComplete(hook)

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLogger, err := NewAuditLogger(auditPath, audit)
	require.NoError(t, err)
	defer auditLogger.Close()
	cm := config.NewConfigManager()
	require.NoError(t, cm.LoadConfigFromRules(nil, config.ActionDeny))
	cm.SetAuditMode(audit)
	sm := &mockStateMachineClient{}
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	for _, ev := range evs {
		reverseDNS.reset()
		processEvent(makeBpfEvent(ev), cm, NewNotificationTracker(sm, logger), auditLogger, nil, nil, logger, enricher, answers)
	}
	return icmpRun{log: buf.String(), audits: readAuditEvents(t, auditPath), notified: sm.calls, answers: answers}
}

// The ops log line and the audit record carry the detail when the event
// has it, and nothing new when it doesn't.
func TestProcessEvent_ICMPDetail(t *testing.T) {
	r := processICMP(t, false, true, icmpEvent(allQuoted, portUnreachable))
	require.Len(t, r.audits, 1)
	audit := r.audits[0]
	assert.Equal(t, EventProtocolBlocked, audit.EventType)
	assert.Equal(t, "ICMP", audit.Protocol)
	assert.Contains(t, r.log, `msg="Protocol blocked"`)
	assert.Contains(t, r.log, `icmp_type=3 icmp_code=3 icmp=port-unreachable triggered_by="UDP 34.254.26.219:41641 -> 10.1.0.118:5353"`)
	require.NotNil(t, audit.ICMP)
	assert.Equal(t, "port-unreachable", audit.ICMP.Name)
	assert.Equal(t, uint16(41641), audit.ICMP.TriggeredBy.SrcPort)

	r = processICMP(t, false, true, icmpEvent(BpfEventFlagICMP, [16]byte{8}))
	assert.Contains(t, r.log, "icmp_type=8 icmp_code=0 icmp=echo-request process=")
	assert.NotContains(t, r.log, "triggered_by")
	require.Len(t, r.audits, 1)
	assert.Nil(t, r.audits[0].ICMP.TriggeredBy)

	r = processICMP(t, false, true, icmpEvent(0, [16]byte{}))
	assert.NotContains(t, r.log, "icmp_type")
	require.Len(t, r.audits, 1)
	assert.Nil(t, r.audits[0].ICMP)
}

// kernelAnswer is the kernel's own ICMP answer as TC reports it: sent on
// the kernel's ICMP socket (the raw-socket flag), with no owner recorded.
func kernelAnswer(flags uint8, detail [16]byte) BpfBlockedEvent {
	ev := icmpEvent(flags|BpfEventFlagICMPRawSock, detail)
	ev.Pid = 0
	return ev
}

// The kernel's reply or error to inbound traffic is dropped, but no denial
// (no audit record, no notification, an Info line instead), and only that.
// Everything else stays a protocol block as before.
func TestProcessEvent_InboundICMPAnswer(t *testing.T) {
	echoRequest := [16]byte{8}
	echoReply := [16]byte{0}
	timeExceeded := [16]byte{11, 0, unix.IPPROTO_UDP, icmpQuoted, 34, 254, 26, 219, 10, 1, 0, 118}
	routerAdvert := [16]byte{9}
	stepTagged := kernelAnswer(allQuoted, portUnreachable)
	stepTagged.StepOrdinal = 7
	owned := kernelAnswer(allQuoted, portUnreachable)
	owned.Pid = 4242
	forwarded := kernelAnswer(allQuoted, portUnreachable)
	forwarded.Flags &^= BpfEventFlagICMPRawSock
	for _, tc := range []struct {
		name   string
		ev     BpfBlockedEvent
		hook   bool // every raw ICMP socket's owner recorded
		audit  bool // an auditing policy: the packet passed
		denial bool
	}{
		{"the kernel's port unreachable", kernelAnswer(allQuoted, portUnreachable), true, false, false},
		{"the kernel's echo reply", kernelAnswer(BpfEventFlagICMP, echoReply), true, false, false},
		{"the kernel's time exceeded", kernelAnswer(BpfEventFlagICMP, timeExceeded), true, false, false},
		{"owners incomplete (no hook, or a scoped shape): reported", kernelAnswer(allQuoted, portUnreachable), false, false, true},
		{"audit mode: the kernel's port unreachable passed, not reported", kernelAnswer(allQuoted, portUnreachable), true, true, false},
		{"audit mode: the kernel's echo reply passed, not reported", kernelAnswer(BpfEventFlagICMP, echoReply), true, true, false},
		{"audit mode: an echo request on the kernel's socket shape, a would-block", kernelAnswer(BpfEventFlagICMP, echoRequest), true, true, true},
		{"no raw-socket flag (a forwarded packet, a container's own kernel's answer, AF_PACKET)", forwarded, true, false, true},
		{"raw ICMP socket with an owner", owned, true, false, true},
		{"raw ICMP socket with a step tag", stepTagged, true, false, true},
		{"echo request on the kernel's socket shape", kernelAnswer(BpfEventFlagICMP, echoRequest), true, false, true},
		{"unclassified type", kernelAnswer(BpfEventFlagICMP, routerAdvert), true, false, true},
		{"no detail (a non-first fragment of the kernel's answer)", kernelAnswer(0, [16]byte{}), true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := processICMP(t, tc.audit, tc.hook, tc.ev)
			if tc.denial {
				require.Len(t, r.audits, 1)
				assert.Equal(t, EventProtocolBlocked, r.audits[0].EventType)
				assert.NotContains(t, r.log, "inbound traffic")
				if tc.audit {
					assert.True(t, r.audits[0].WouldDeny, "a would-block")
					assert.False(t, r.audits[0].Blocked)
					assert.Empty(t, r.notified, "an audit-mode denial notifies no one")
					assert.Contains(t, r.log, `level=INFO msg="Protocol would be blocked (audit mode)"`)
					assert.Equal(t, uint8(tc.ev.SrcIp6[0]), r.audits[0].ICMP.Type, "with its detail")
					return
				}
				assert.True(t, r.audits[0].Blocked)
				assert.Len(t, r.notified, 1)
				assert.Contains(t, r.log, `level=INFO msg="Protocol blocked"`)
				return
			}
			assert.Empty(t, r.audits, "no audit record, block or would-block")
			assert.Empty(t, r.notified, "no block notification")
			assert.NotContains(t, r.log, "Protocol blocked")
			assert.NotContains(t, r.log, "Protocol would be blocked")
			dropped, passed := r.answers.Unreported()
			if tc.audit {
				// The packet passed: the line must not say dropped.
				assert.Contains(t, r.log, `level=INFO msg="ICMP reply to inbound traffic passed (audit mode)"`)
				assert.NotContains(t, r.log, "dropped")
				assert.Equal(t, [2]uint64{0, 1}, [2]uint64{dropped, passed})
			} else {
				assert.Contains(t, r.log, `level=INFO msg="ICMP reply to inbound traffic dropped"`)
				assert.Equal(t, [2]uint64{1, 0}, [2]uint64{dropped, passed})
			}
			assert.Contains(t, r.log, "dst_ip=34.254.26.219")
			assert.Contains(t, r.log, "denial=false")
		})
	}
}

// The first answer to each destination at Info, repeats at Debug, all
// counted.
func TestProcessEvent_InboundICMPAnswerLoggedOnce(t *testing.T) {
	answer := kernelAnswer(allQuoted, portUnreachable)
	reply := kernelAnswer(BpfEventFlagICMP, [16]byte{0})
	elsewhere := answer
	elsewhere.DstIp = ipv4ToUint32("65.109.70.23")
	r := processICMP(t, false, true, answer, answer, answer, reply, elsewhere)
	assert.Equal(t, 2, strings.Count(r.log, `level=INFO msg="ICMP reply to inbound traffic dropped"`))
	assert.Equal(t, 3, strings.Count(r.log, `level=DEBUG msg="ICMP reply to inbound traffic dropped"`))
	assert.Empty(t, r.audits)
	dropped, passed := r.answers.Unreported()
	assert.Equal(t, uint64(5), dropped)
	assert.Zero(t, passed)
}

// Past a dozen destinations, one Info line says the rest go to Debug, and
// they do.
func TestInboundICMPLogBounded(t *testing.T) {
	var l inboundICMPLog
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	d := &ICMPDetail{Type: 3, Code: 3, Name: "port-unreachable"}
	for i := range inboundICMPAnswerDestinations + 5 {
		dst := fmt.Sprintf("192.0.2.%d", i+1)
		l.report("10.0.0.1", dst, func() string { return dst }, true, d, logger)
	}
	out := buf.String()
	assert.Equal(t, inboundICMPAnswerDestinations, strings.Count(out, `level=INFO msg="ICMP reply to inbound traffic dropped"`))
	assert.Equal(t, 1, strings.Count(out, "the rest at Debug"))
	assert.Equal(t, 5, strings.Count(out, `level=DEBUG msg="ICMP reply to inbound traffic dropped"`))
	assert.Equal(t, uint64(inboundICMPAnswerDestinations+5), l.dropped.Load())
}

// The display name is resolved only for a line that is written: with the
// logger at Info, never for the repeats and the overflow, which go to Debug.
func TestInboundICMPLogResolvesOnlyWhenLogging(t *testing.T) {
	var l inboundICMPLog
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo}))
	resolved := 0
	name := func() string { resolved++; return "x" }
	d := &ICMPDetail{Type: 3, Code: 3, Name: "port-unreachable"}
	for range 3 {
		for i := range inboundICMPAnswerDestinations + 5 {
			l.report("10.0.0.1", fmt.Sprintf("192.0.2.%d", i+1), name, true, d, logger)
		}
	}
	assert.Equal(t, inboundICMPAnswerDestinations, resolved)
}

// An audit record without the detail serializes as before.
func TestAuditEventICMPOmitted(t *testing.T) {
	b, err := json.Marshal(AuditEvent{EventType: EventProtocolBlocked, Protocol: "ICMP"})
	require.NoError(t, err)
	assert.NotContains(t, string(b), "icmp\"")
	b, err = json.Marshal(AuditEvent{EventType: EventProtocolBlocked, ICMP: &ICMPDetail{Type: 0, Code: 0, Name: "echo-reply"}})
	require.NoError(t, err)
	assert.Contains(t, string(b), `"icmp":{"type":0,"code":0,"name":"echo-reply"}`)
}

// The decision comes before the event is prepared: the kernel's answer
// costs no reverse lookup.
func TestProcessEvent_InboundICMPAnswerCostsNoLookup(t *testing.T) {
	_, res := useScriptedReverseDNS(t, scriptedAnswer{names: []string{"host.example."}})
	r := processICMP(t, false, true, kernelAnswer(allQuoted, portUnreachable))
	assert.Empty(t, r.audits)
	assert.Empty(t, res.callTimes(), "no reverse lookup for an answer that is not a denial")

	request := kernelAnswer(BpfEventFlagICMP, [16]byte{8})
	request.DstIp = ipv4ToUint32("198.51.100.9")
	processICMP(t, false, true, request)
	assert.Len(t, res.callTimes(), 1, "a denial is still looked up")
}

// Enrichment comes before the decision: it can restore the owner of a host
// flow whose map_sock_pid entry was evicted, from the flow's origin record,
// and then the answer is a protocol block naming it, named as a denial is.
func TestProcessEvent_InboundICMPAnswerEnrichedOwner(t *testing.T) {
	_, res := useScriptedReverseDNS(t, scriptedAnswer{names: []string{"host.example."}})
	r := processICMPEnriched(t, false, true, ownerEnricher{pid: 4242}, kernelAnswer(allQuoted, portUnreachable))
	require.Len(t, r.audits, 1)
	assert.Equal(t, EventProtocolBlocked, r.audits[0].EventType)
	assert.Equal(t, uint32(4242), r.audits[0].PID)
	assert.Len(t, res.callTimes(), 1, "its destination looked up, as a denial's is")
	assert.NotContains(t, r.log, "inbound traffic")

	r = processICMPEnriched(t, false, true, ownerEnricher{}, kernelAnswer(allQuoted, portUnreachable))
	assert.Empty(t, r.audits, "enrichment found no owner")
}

// A nil ICMPAnswers demotes nothing.
func TestProcessEvent_NilICMPAnswers(t *testing.T) {
	assert.False(t, (*ICMPAnswers)(nil).kernelAnswer(&ICMPDetail{Type: 3}, BpfEventFlagICMPRawSock, true))
	dropped, passed := (*ICMPAnswers)(nil).Unreported()
	assert.Zero(t, dropped+passed)
}

// The zero ICMPAnswers is ready: no panic on a demoted answer or at
// shutdown.
func TestICMPAnswersZeroValue(t *testing.T) {
	var a ICMPAnswers
	assert.False(t, a.kernelAnswer(&ICMPDetail{Type: 3}, BpfEventFlagICMPRawSock, true), "demotes nothing until set")
	a.SetOwnersComplete(true)
	d := &ICMPDetail{Type: 3, Code: 3, Name: "port-unreachable"}
	require.True(t, a.kernelAnswer(d, BpfEventFlagICMPRawSock, true))
	a.report("10.0.0.1", "192.0.2.1", func() string { return "192.0.2.1" }, false, d, slog.New(slog.DiscardHandler))
	dropped, passed := a.Unreported()
	assert.Equal(t, [2]uint64{0, 1}, [2]uint64{dropped, passed})
}

// orderEnricher records whether the record was already named when
// enrichment ran.
type orderEnricher struct{ namedAtEnrich *bool }

func (e orderEnricher) Enrich(a *AuditEvent, _ *BpfBlockedEvent) {
	*e.namedAtEnrich = a.DstHostname != ""
}

// Every event but an ICMP answer candidate is named, then enriched, as on
// main: the naming gives the origin reader time to insert a fresh record.
// A candidate is enriched first, and named only if it has an owner.
func TestProcessEvent_EnrichmentOrder(t *testing.T) {
	run := func(ev BpfBlockedEvent) bool {
		var named bool
		auditLogger, err := NewAuditLogger(filepath.Join(t.TempDir(), "audit.jsonl"), false)
		require.NoError(t, err)
		defer auditLogger.Close()
		cm := config.NewConfigManager()
		require.NoError(t, cm.LoadConfigFromRules(nil, config.ActionDeny))
		cm.UpdateDNSMapping("edge.example", "34.254.26.219")
		answers := NewICMPAnswers()
		answers.SetOwnersComplete(true)
		reverseDNS.reset()
		processEvent(makeBpfEvent(ev), cm, nil, auditLogger, nil, nil, newTestLogger(), orderEnricher{&named}, answers)
		return named
	}
	tcp := BpfBlockedEvent{
		IpVersion: 4, IpProto: unix.IPPROTO_TCP, SrcIp: ipv4ToUint32("10.1.0.118"),
		DstIp: ipv4ToUint32("34.254.26.219"), SrcPort: 40000, DstPort: 443,
	}
	assert.True(t, run(tcp), "a TCP denial: named, then enriched")
	assert.True(t, run(kernelAnswer(BpfEventFlagICMP, [16]byte{8})), "an ICMP request: named, then enriched")
	assert.False(t, run(kernelAnswer(allQuoted, portUnreachable)), "an answer candidate: enriched first")
}

// icmp6Event is a denied ICMPv6 event from 2001:db8::118 to 2001:db8:77::7
// as cw_tc_egress writes it: the detail (icmp6_detail's bytes) over SrcIp
// and DstIp.
func icmp6Event(flags uint8, detail [8]byte) BpfBlockedEvent {
	ev := BpfBlockedEvent{
		IpVersion: 6, IpProto: 58, Flags: flags, DstPort: 58,
		SrcIp:  binary.NativeEndian.Uint32(detail[0:4]),
		DstIp:  binary.NativeEndian.Uint32(detail[4:8]),
		SrcIp6: netip.MustParseAddr("2001:db8::118").As16(),
		DstIp6: netip.MustParseAddr("2001:db8:77::7").As16(),
	}
	return ev
}

// portUnreachable6 is type 1 code 4 quoting UDP 41641 -> 5353.
var portUnreachable6 = [8]byte{1, 4, icmpQuoted | icmpQuotedPorts, unix.IPPROTO_UDP, 0xa2, 0xa9, 0x14, 0xe9}

func TestICMP6DetailFromEvent(t *testing.T) {
	ev := icmp6Event(BpfEventFlagICMP, portUnreachable6)
	d := icmpDetailFromEvent(&ev)
	assert.Equal(t, &ICMPDetail{V6: true, Type: 1, Code: 4, Name: "port-unreachable", TriggeredBy: &ICMPQuotedPacket{
		Protocol: "UDP", PortsRead: true, SrcPort: 41641, DstPort: 5353,
	}}, d)
	assert.Equal(t, "UDP port 41641 -> port 5353", d.TriggeredBy.String())
	assert.Equal(t, ICMPError, d.Kind())

	echoReply := icmp6Event(BpfEventFlagICMP, [8]byte{129})
	assert.Equal(t, &ICMPDetail{V6: true, Type: 129, Name: "echo-reply"}, icmpDetailFromEvent(&echoReply))
	none := icmp6Event(0, [8]byte{129})
	assert.Nil(t, icmpDetailFromEvent(&none), "the flag, not the bytes, says there is detail")
	tcp := icmp6Event(BpfEventFlagICMP, [8]byte{128})
	tcp.IpProto = unix.IPPROTO_TCP
	assert.Nil(t, icmpDetailFromEvent(&tcp))
}

func TestClassifyICMPv6(t *testing.T) {
	for typ, want := range map[uint8]ICMPKind{
		1: ICMPError, 2: ICMPError, 3: ICMPError, 4: ICMPError, 128: ICMPRequest, 129: ICMPReply,
		133: ICMPNeighbourDiscovery, 134: ICMPNeighbourDiscovery, 135: ICMPNeighbourDiscovery,
		136: ICMPNeighbourDiscovery, 137: ICMPNeighbourDiscovery, 0: ICMPOther, 5: ICMPOther, 138: ICMPOther,
	} {
		assert.Equal(t, want, ClassifyICMPv6(typ), "type %d", typ)
	}
}

func TestICMP6Name(t *testing.T) {
	for _, c := range []struct {
		typ, code uint8
		want      string
	}{
		{128, 0, "echo-request"},
		{129, 0, "echo-reply"},
		{1, 4, "port-unreachable"},
		{1, 0, "no-route"},
		{1, 9, "destination-unreachable"},
		{2, 0, "packet-too-big"},
		{3, 0, "time-exceeded"},
		{4, 0, "parameter-problem"},
		{133, 0, "router-solicitation"},
		{134, 0, "router-advertisement"},
		{135, 0, "neighbor-solicitation"},
		{136, 0, "neighbor-advertisement"},
		{137, 0, "redirect"},
		{200, 0, "type-200"},
	} {
		assert.Equal(t, c.want, icmp6Name(c.typ, c.code))
	}
}

// The ICMPv6 error types cw_tc_egress reads a quote for are ClassifyICMPv6's.
func TestICMP6ErrorTypesMatchTcSource(t *testing.T) {
	src, err := os.ReadFile("../../bpf/tcbpf.c")
	require.NoError(t, err)
	require.Contains(t, string(src), "static __always_inline int icmp6_is_error(__u8 type) {\n    return type >= 1 && type <= 4;\n}")
	var inGo []uint8
	for typ := range 256 {
		if ClassifyICMPv6(uint8(typ)) == ICMPError {
			inGo = append(inGo, uint8(typ))
		}
	}
	assert.Equal(t, []uint8{1, 2, 3, 4}, inGo)
}

// The kernel's ICMPv6 answers (echo reply, errors 1-4) from its own ICMPv6
// socket, unowned, with the owner hook complete, are not reported, as on
// IPv4. Everything else denied is a protocol block: a request, a
// neighbour advertisement sent off the link, an owned answer.
func TestProcessEvent_InboundICMPv6Answer(t *testing.T) {
	answer := func(detail [8]byte) BpfBlockedEvent {
		return icmp6Event(BpfEventFlagICMP|BpfEventFlagICMPRawSock, detail)
	}
	owned := answer(portUnreachable6)
	owned.Pid = 4242
	ownedNA := answer([8]byte{136})
	ownedNA.Pid = 4242
	for _, tc := range []struct {
		name   string
		ev     BpfBlockedEvent
		audit  bool
		denial bool
		msg    string // the not-reported line's message
	}{
		{"the kernel's port unreachable", answer(portUnreachable6), false, false, "ICMP reply to inbound traffic dropped"},
		{"the kernel's echo reply", answer([8]byte{129}), false, false, "ICMP reply to inbound traffic dropped"},
		{"the kernel's packet too big", answer([8]byte{2}), false, false, "ICMP reply to inbound traffic dropped"},
		// Its own neighbour discovery off the link: a probe to a neighbour
		// something already sent to, an advertisement answering an inbound
		// solicitation.
		{
			"the kernel's neighbour solicitation off the link", answer([8]byte{135}), false, false,
			"ICMPv6 neighbour discovery to a destination off the link dropped",
		},
		{
			"the kernel's neighbour advertisement off the link", answer([8]byte{136}), false, false,
			"ICMPv6 neighbour discovery to a destination off the link dropped",
		},
		{
			"the kernel's neighbour advertisement, audit mode", answer([8]byte{136}), true, false,
			"ICMPv6 neighbour discovery to a destination off the link passed (audit mode)",
		},
		{"an echo request", answer([8]byte{128}), false, true, ""},
		{"an owned port unreachable", owned, false, true, ""},
		{"an owned neighbour advertisement (a process crafting it)", ownedNA, false, true, ""},
		{"a neighbour advertisement without the flag (forwarded, AF_PACKET)", icmp6Event(BpfEventFlagICMP, [8]byte{136}), false, true, ""},
		{"no raw-socket flag", icmp6Event(BpfEventFlagICMP, portUnreachable6), false, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := processICMP(t, tc.audit, true, tc.ev)
			if tc.denial {
				require.Len(t, r.audits, 1)
				assert.Equal(t, EventProtocolBlocked, r.audits[0].EventType)
				assert.Equal(t, "ICMPv6", r.audits[0].Protocol)
				require.NotNil(t, r.audits[0].ICMP)
				assert.True(t, r.audits[0].ICMP.V6)
				return
			}
			assert.Empty(t, r.audits)
			assert.Contains(t, r.log, `level=INFO msg="`+tc.msg+`"`)
			assert.Contains(t, r.log, "dst_ip=2001:db8:77::7")
		})
	}
	r := processICMP(t, false, true, answer(portUnreachable6))
	assert.Contains(t, r.log, `kind=error icmp_type=1 icmp_code=4 icmp=port-unreachable triggered_by="UDP port 41641 -> port 5353"`)
}
