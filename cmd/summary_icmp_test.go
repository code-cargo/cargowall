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
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/code-cargo/cargowall/pkg/events"
)

func icmpBlock(ts time.Time, d *events.ICMPDetail) events.AuditEvent {
	return events.AuditEvent{
		Timestamp: ts, EventType: events.EventProtocolBlocked, DstIP: "34.254.26.219",
		Protocol: "ICMP", Process: "nc", PID: 77, Blocked: true, ICMP: d,
	}
}

func portUnreachableFrom(port uint16) *events.ICMPDetail {
	return &events.ICMPDetail{Type: 3, Code: 3, Name: "port-unreachable", TriggeredBy: &events.ICMPQuotedPacket{
		Protocol: "UDP", SrcIP: "34.254.26.219", DstIP: "10.1.0.118", SrcPort: port, DstPort: 5353,
	}}
}

func TestSummary_EventDestination_ICMPDetail(t *testing.T) {
	c := &SummaryCmd{}
	ts := time.Now()
	assert.Equal(t, "34.254.26.219 (ICMP port-unreachable, answering UDP)", c.eventDestination(icmpBlock(ts, portUnreachableFrom(41641))))
	assert.Equal(t, "34.254.26.219 (ICMP echo-request)", c.eventDestination(icmpBlock(ts, &events.ICMPDetail{Type: 8, Name: "echo-request"})))
	assert.Equal(t, "34.254.26.219 (ICMP)", c.eventDestination(icmpBlock(ts, nil)))
}

// Repeats of one message to one host fold into one row, whatever ports the
// packets they answer had; a different message to the host is its own row.
func TestSummary_DeduplicateICMPMessages(t *testing.T) {
	ts := time.Now()
	steps := []StepEvents{{Step: GitHubStep{Name: "build"}, Events: []events.AuditEvent{
		icmpBlock(ts, portUnreachableFrom(41641)),
		icmpBlock(ts, portUnreachableFrom(52000)),
		icmpBlock(ts, &events.ICMPDetail{Type: 8, Name: "echo-request"}),
		icmpBlock(ts, &events.ICMPDetail{Type: 8, Name: "echo-request"}),
	}}}
	deduplicateStepEvents(steps)
	require.Len(t, steps[0].Events, 2)
	assert.Equal(t, uint16(41641), steps[0].Events[0].ICMP.TriggeredBy.SrcPort)
	assert.Equal(t, "echo-request", steps[0].Events[1].ICMP.Name)
}

// Through the whole summary from an audit log: the message shows on the
// denied row. (An ICMP answer to inbound traffic writes no audit record at
// all, so the summary has nothing to count: see pkg/events.)
func TestSummary_Run_ICMPDetail(t *testing.T) {
	ts := time.Now()
	out := runSummary(t, []events.AuditEvent{icmpBlock(ts, portUnreachableFrom(41641)), icmpBlock(ts, portUnreachableFrom(52000))})
	assert.Contains(t, out, "34.254.26.219 (ICMP port-unreachable, answering UDP)")
	assert.Equal(t, 1, strings.Count(out, "34.254.26.219 (ICMP port-unreachable, answering UDP)"))
}
