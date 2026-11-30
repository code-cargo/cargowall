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
	"encoding/json"
	"log/slog"
	"path/filepath"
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
var portUnreachable = [16]byte{3, 3, unix.IPPROTO_UDP, 0, 34, 254, 26, 219, 10, 1, 0, 118, 0xa2, 0xa9, 0x14, 0xe9}

const allQuoted = BpfEventFlagICMP | BpfEventFlagICMPQuoted | BpfEventFlagICMPQuotedPorts

func TestICMPDetailFromEvent(t *testing.T) {
	t.Run("an error with the packet it answers", func(t *testing.T) {
		ev := icmpEvent(allQuoted, portUnreachable)
		assert.Equal(t, &ICMPDetail{Type: 3, Code: 3, Name: "port-unreachable", TriggeredBy: &ICMPQuotedPacket{
			Protocol: "UDP", SrcIP: "34.254.26.219", DstIP: "10.1.0.118", SrcPort: 41641, DstPort: 5353,
		}}, icmpDetailFromEvent(&ev))
	})
	t.Run("a quoted packet without ports", func(t *testing.T) {
		ev := icmpEvent(BpfEventFlagICMP|BpfEventFlagICMPQuoted, portUnreachable)
		q := icmpDetailFromEvent(&ev).TriggeredBy
		require.NotNil(t, q)
		assert.Zero(t, q.SrcPort)
		assert.Zero(t, q.DstPort)
		assert.Equal(t, "UDP 34.254.26.219 -> 10.1.0.118", q.String())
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
		"EVENT_FLAG_ICMP":              BpfEventFlagICMP,
		"EVENT_FLAG_ICMP_QUOTED":       BpfEventFlagICMPQuoted,
		"EVENT_FLAG_ICMP_QUOTED_PORTS": BpfEventFlagICMPQuotedPorts,
	})
}

func TestClassifyICMP(t *testing.T) {
	for typ, want := range map[uint8]ICMPKind{
		0: ICMPReply, 3: ICMPError, 4: ICMPError, 5: ICMPError, 8: ICMPRequest, 9: ICMPOther, 10: ICMPRequest,
		11: ICMPError, 12: ICMPError, 13: ICMPRequest, 14: ICMPReply, 15: ICMPRequest, 16: ICMPReply,
		17: ICMPRequest, 18: ICMPReply, 42: ICMPOther, 255: ICMPOther,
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
	assert.Equal(t, "type-42", icmpName(42, 0))
}

func TestICMPDetailSummary(t *testing.T) {
	var none *ICMPDetail
	assert.Empty(t, none.Summary())
	assert.Equal(t, "echo-request", (&ICMPDetail{Type: 8, Name: "echo-request"}).Summary())
	ev := icmpEvent(allQuoted, portUnreachable)
	assert.Equal(t, "port-unreachable, answering UDP", icmpDetailFromEvent(&ev).Summary())
}

// icmpRun is what processEvent made of one event: the log, the audit
// records and the notifications.
type icmpRun struct {
	log      string
	audits   []AuditEvent
	notified []mockSMCall
}

// processICMP runs events through processEvent under a deny-all policy, in
// enforce or audit mode, with a fresh once-per-destination log.
func processICMP(t *testing.T, audit bool, evs ...BpfBlockedEvent) icmpRun {
	t.Helper()
	return processICMPEnriched(t, audit, nil, evs...)
}

// icmpEnricher attributes every event it is asked about as attr says.
type icmpEnricher struct {
	attr  AuditEvent
	calls int
}

func (f *icmpEnricher) Enrich(a *AuditEvent, _ *BpfBlockedEvent) {
	f.calls++
	if f.attr.PID != 0 {
		a.PID = f.attr.PID
	}
	if f.attr.Process != "" && a.Process == "" {
		a.Process = f.attr.Process
	}
	if f.attr.StepOrdinal != 0 {
		a.StepOrdinal = f.attr.StepOrdinal
	}
	a.ContainerOrigin = a.ContainerOrigin || f.attr.ContainerOrigin
	if f.attr.ContainerID != "" {
		a.ContainerID = f.attr.ContainerID
	}
}

// processICMPEnriched is processICMP with container enrichment.
func processICMPEnriched(t *testing.T, audit bool, enricher ContainerEnricher, evs ...BpfBlockedEvent) icmpRun {
	t.Helper()
	saved := inboundICMPAnswers
	inboundICMPAnswers = newInboundICMPLog(4096)
	t.Cleanup(func() { inboundICMPAnswers = saved })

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
		processEvent(makeBpfEvent(ev), cm, NewNotificationTracker(sm, logger), auditLogger, nil, nil, logger, enricher)
	}
	return icmpRun{log: buf.String(), audits: readAuditEvents(t, auditPath), notified: sm.calls}
}

// The ops log line and the audit record carry the detail when the event
// has it, and nothing new when it doesn't.
func TestProcessEvent_ICMPDetail(t *testing.T) {
	r := processICMP(t, false, icmpEvent(allQuoted, portUnreachable))
	require.Len(t, r.audits, 1)
	audit := r.audits[0]
	assert.Equal(t, EventProtocolBlocked, audit.EventType)
	assert.Equal(t, "ICMP", audit.Protocol)
	assert.Contains(t, r.log, `msg="Protocol blocked"`)
	assert.Contains(t, r.log, `icmp_type=3 icmp_code=3 icmp=port-unreachable triggered_by="UDP 34.254.26.219:41641 -> 10.1.0.118:5353"`)
	require.NotNil(t, audit.ICMP)
	assert.Equal(t, "port-unreachable", audit.ICMP.Name)
	assert.Equal(t, uint16(41641), audit.ICMP.TriggeredBy.SrcPort)

	r = processICMP(t, false, icmpEvent(BpfEventFlagICMP, [16]byte{8}))
	assert.Contains(t, r.log, "icmp_type=8 icmp_code=0 icmp=echo-request process=")
	assert.NotContains(t, r.log, "triggered_by")
	require.Len(t, r.audits, 1)
	assert.Nil(t, r.audits[0].ICMP.TriggeredBy)

	r = processICMP(t, false, icmpEvent(0, [16]byte{}))
	assert.NotContains(t, r.log, "icmp_type")
	require.Len(t, r.audits, 1)
	assert.Nil(t, r.audits[0].ICMP)
}

// A reply or error no known process sent is the kernel answering inbound
// traffic: dropped, but no denial (no audit record, no notification, an
// Info line instead). Everything else stays a protocol block.
func TestProcessEvent_InboundICMPAnswer(t *testing.T) {
	echoRequest := [16]byte{8}
	echoReply := [16]byte{0}
	timeExceeded := [16]byte{11, 0, unix.IPPROTO_UDP, 0, 34, 254, 26, 219, 10, 1, 0, 118}
	routerAdvert := [16]byte{9}
	for _, tc := range []struct {
		name     string
		flags    uint8
		detail   [16]byte
		owned    bool
		denial   bool
		ordinal  uint32     // the socket's step tag
		enriched AuditEvent // what container enrichment attributes
	}{
		{"unowned port unreachable", allQuoted, portUnreachable, false, false, 0, AuditEvent{}},
		{"unowned echo reply", BpfEventFlagICMP, echoReply, false, false, 0, AuditEvent{}},
		{"unowned time exceeded", BpfEventFlagICMP | BpfEventFlagICMPQuoted, timeExceeded, false, false, 0, AuditEvent{}},
		{"unowned echo request", BpfEventFlagICMP, echoRequest, false, true, 0, AuditEvent{}},
		{"unowned unclassified type", BpfEventFlagICMP, routerAdvert, false, true, 0, AuditEvent{}},
		{"owned port unreachable", allQuoted, portUnreachable, true, true, 0, AuditEvent{}},
		{"owned echo reply", BpfEventFlagICMP, echoReply, true, true, 0, AuditEvent{}},
		{"owned echo request", BpfEventFlagICMP, echoRequest, true, true, 0, AuditEvent{}},
		{"no detail, unowned", 0, [16]byte{}, false, true, 0, AuditEvent{}},
		{"no detail, owned", 0, [16]byte{}, true, true, 0, AuditEvent{}},
		// A kernel socket is never step-tagged and never joins a container:
		// any of these is a job process's socket, though no pid was recorded.
		{"step-tagged port unreachable", allQuoted, portUnreachable, false, true, 7, AuditEvent{}},
		{"port unreachable enrichment gives a pid", allQuoted, portUnreachable, false, true, 0, AuditEvent{PID: 31337}},
		{"port unreachable enrichment gives a step", allQuoted, portUnreachable, false, true, 0, AuditEvent{StepOrdinal: 9}},
		{"port unreachable enrichment gives a container", allQuoted, portUnreachable, false, true, 0, AuditEvent{ContainerOrigin: true, ContainerID: "abcdef123456"}},
		{"port unreachable enrichment ambiguous between containers", allQuoted, portUnreachable, false, true, 0, AuditEvent{ContainerOrigin: true}},
		{"echo reply enrichment finds nothing", BpfEventFlagICMP, echoReply, false, false, 0, AuditEvent{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := icmpEvent(tc.flags, tc.detail)
			if !tc.owned {
				ev.Pid = 0
			}
			ev.StepOrdinal = tc.ordinal
			r := processICMPEnriched(t, false, &icmpEnricher{attr: tc.enriched}, ev)
			if tc.denial {
				require.Len(t, r.audits, 1)
				assert.Equal(t, EventProtocolBlocked, r.audits[0].EventType)
				// Enrichment run before the decision lands on the record.
				assert.Equal(t, tc.enriched.ContainerID, r.audits[0].ContainerID)
				assert.Equal(t, tc.enriched.ContainerOrigin, r.audits[0].ContainerOrigin)
				if tc.enriched.PID != 0 {
					assert.Equal(t, tc.enriched.PID, r.audits[0].PID)
				}
				if s := max(tc.ordinal, tc.enriched.StepOrdinal); s != 0 {
					assert.Equal(t, s, r.audits[0].StepOrdinal)
				}
				assert.Len(t, r.notified, 1)
				assert.Contains(t, r.log, `level=INFO msg="Protocol blocked"`)
				assert.NotContains(t, r.log, "inbound traffic")
				return
			}
			assert.Empty(t, r.audits, "no audit record")
			assert.Empty(t, r.notified, "no block notification")
			assert.NotContains(t, r.log, "Protocol blocked")
			assert.Contains(t, r.log, `level=INFO msg="ICMP reply to inbound traffic dropped"`)
			assert.Contains(t, r.log, "dst_ip=34.254.26.219")
			assert.Contains(t, r.log, "denial=false")
		})
	}
}

// Once per destination and message at Info, then Debug; a new message or
// destination gets its own Info line.
func TestProcessEvent_InboundICMPAnswerLoggedOnce(t *testing.T) {
	unowned := icmpEvent(allQuoted, portUnreachable)
	unowned.Pid = 0
	reply := icmpEvent(BpfEventFlagICMP, [16]byte{0})
	reply.Pid = 0
	elsewhere := unowned
	elsewhere.DstIp = ipv4ToUint32("65.109.70.23")
	r := processICMP(t, false, unowned, unowned, unowned, reply, elsewhere)
	assert.Equal(t, 3, strings.Count(r.log, `level=INFO msg="ICMP reply to inbound traffic dropped"`))
	assert.Equal(t, 2, strings.Count(r.log, `level=DEBUG msg="ICMP reply to inbound traffic dropped"`))
	assert.Empty(t, r.audits)

	// Under audit mode the packet passes; the line says so.
	r = processICMP(t, true, unowned)
	assert.Contains(t, r.log, `msg="ICMP reply to inbound traffic would be dropped (audit mode)"`)
	assert.Empty(t, r.audits)
}

// The once-per-destination memory is bounded: past it, Debug only.
func TestInboundICMPLogBounded(t *testing.T) {
	l := newInboundICMPLog(1)
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	d := &ICMPDetail{Name: "echo-reply"}
	l.report("10.0.0.1", "192.0.2.1", "192.0.2.1", true, d, logger)
	l.report("10.0.0.1", "192.0.2.2", "192.0.2.2", true, d, logger)
	assert.Equal(t, 1, strings.Count(buf.String(), "level=INFO"))
	assert.Equal(t, 1, strings.Count(buf.String(), "level=DEBUG"))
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

// The decision comes before the event is prepared: an inbound answer costs
// no reverse lookup, and enrichment runs once for an event it then names.
func TestProcessEvent_InboundICMPAnswerCostsNoLookup(t *testing.T) {
	_, res := useScriptedReverseDNS(t, scriptedAnswer{names: []string{"host.example."}})
	unowned := icmpEvent(allQuoted, portUnreachable)
	unowned.Pid = 0
	r := processICMP(t, false, unowned)
	assert.Empty(t, r.audits)
	assert.Empty(t, res.callTimes(), "no reverse lookup for an answer that is not a denial")

	request := icmpEvent(BpfEventFlagICMP, [16]byte{8})
	request.Pid = 0
	request.DstIp = ipv4ToUint32("198.51.100.9")
	processICMP(t, false, request)
	assert.Len(t, res.callTimes(), 1, "a denial is still looked up")

	enricher := &icmpEnricher{attr: AuditEvent{ContainerOrigin: true}}
	r = processICMPEnriched(t, false, enricher, unowned)
	require.Len(t, r.audits, 1)
	assert.Equal(t, 1, enricher.calls, "enrichment runs once")
}
