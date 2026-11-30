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
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
		Protocol: "UDP", SrcIP: "34.254.26.219", DstIP: "10.1.0.118", PortsRead: true, SrcPort: port, DstPort: 5353,
	}}
}

func TestSummary_EventDestination_ICMPDetail(t *testing.T) {
	c := &SummaryCmd{}
	ts := time.Now()
	row := icmpBlock(ts, portUnreachableFrom(41641))
	assert.Equal(t, "34.254.26.219 (ICMP: echo-request, port-unreachable answering UDP)",
		c.eventDestination(row, "echo-request", "port-unreachable answering UDP"))
	assert.Equal(t, "34.254.26.219 (ICMP)", c.eventDestination(icmpBlock(ts, nil)))
	// Bounded: the first few, then a count.
	assert.Equal(t, "34.254.26.219 (ICMP: a, b, c, +2 more)", c.eventDestination(row, "a", "b", "c", "d", "e"))
}

// One row per host and protocol, as before the detail: repeats fold
// whatever ports the packets they answer had, and the row lists each
// message its events were, once.
func TestSummary_DeduplicateICMPMessages(t *testing.T) {
	ts := time.Now()
	steps := []StepEvents{{Step: GitHubStep{Name: "build"}, Events: []events.AuditEvent{
		icmpBlock(ts, &events.ICMPDetail{Type: 8, Name: "echo-request"}),
		icmpBlock(ts, portUnreachableFrom(41641)),
		icmpBlock(ts, portUnreachableFrom(52000)),
		icmpBlock(ts, &events.ICMPDetail{Type: 8, Name: "echo-request"}),
	}}}
	deduplicateStepEvents(steps)
	require.Len(t, steps[0].Events, 1)
	assert.Equal(t, []string{"echo-request", "port-unreachable answering UDP"}, steps[0].icmp[rowKey(steps[0].Events[0])])
}

// Through the whole summary from an audit log: one row, its messages
// listed, one protocol block counted.
func TestSummary_Run_ICMPDetail(t *testing.T) {
	ts := time.Now()
	out := runSummary(t, []events.AuditEvent{
		icmpBlock(ts, portUnreachableFrom(41641)),
		icmpBlock(ts, &events.ICMPDetail{Type: 8, Name: "echo-request"}),
	})
	assert.Equal(t, 1, strings.Count(out, "34.254.26.219 (ICMP: port-unreachable answering UDP, echo-request)"), out)
	assert.Contains(t, out, "| Protocols blocked | 1 |")
}

// One process denied two ICMP messages to one host: one row in the rendered
// summary and one pushed event, from the same groups.
func TestPushToApi_ICMPMessagesOneEvent(t *testing.T) {
	var got struct {
		Steps []struct {
			Events []map[string]any `json:"events"`
		} `json:"steps"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"job_id": "job-1"}`))
	}))
	t.Cleanup(srv.Close)

	ts := time.Now()
	steps := []StepEvents{{Step: GitHubStep{Name: "build"}, Events: []events.AuditEvent{
		icmpBlock(ts, portUnreachableFrom(41641)),
		icmpBlock(ts, &events.ICMPDetail{Type: 8, Name: "echo-request"}),
	}}}
	deduplicateStepEvents(steps)
	require.Len(t, steps[0].Events, 1, "one row in the summary")

	c := &SummaryCmd{ApiUrl: srv.URL, Token: "test-token", JobName: "build"}
	_, err := c.pushToApi(steps, nil, steps[0].Events)
	require.NoError(t, err)
	require.Len(t, got.Steps, 1)
	assert.Len(t, got.Steps[0].Events, 1, "one pushed event")
}

// A run whose only ICMP traffic was the kernel's answers to inbound traffic
// has no record of them (pkg/events writes none), so its summary shows
// nothing denied.
func TestSummary_Run_NoDeniedWithoutICMPRecords(t *testing.T) {
	ts := time.Now()
	out := runSummary(t, []events.AuditEvent{makeEvent(t, events.EventConnectionAllowed, "github.com", "140.82.114.3", "git", 443, ts)})
	assert.Contains(t, out, "| Protocols blocked | 0 |")
	assert.NotContains(t, out, "(ICMP")
}

// The dedup backfills fields onto the row it keeps; the row's ICMP label,
// found at render by the row's key, survives it.
func TestSummary_BackfilledRowKeepsICMPLabel(t *testing.T) {
	ts := time.Now()
	later := icmpBlock(ts, &events.ICMPDetail{Type: 8, Name: "echo-request"})
	later.CNAMEChain = []string{"a.example", "b.example"}
	later.AutoAllowedType = "dns"
	steps := []StepEvents{{Step: GitHubStep{Name: "build"}, Events: []events.AuditEvent{
		icmpBlock(ts, portUnreachableFrom(41641)),
		later,
	}}}
	deduplicateStepEvents(steps)
	require.Len(t, steps[0].Events, 1)
	row := steps[0].Events[0]
	require.Equal(t, later.CNAMEChain, row.CNAMEChain, "backfilled")
	require.Equal(t, "dns", row.AutoAllowedType, "backfilled")
	assert.Equal(t, "34.254.26.219 (ICMP: port-unreachable answering UDP, echo-request)",
		(&SummaryCmd{}).eventDestination(row, steps[0].icmp[rowKey(row)]...))

	out := runSummary(t, []events.AuditEvent{icmpBlock(ts, portUnreachableFrom(41641)), later})
	assert.Contains(t, out, "34.254.26.219 (ICMP: port-unreachable answering UDP, echo-request)")
}
