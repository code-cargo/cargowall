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

package events_test

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/code-cargo/cargowall/cmd"
	"github.com/code-cargo/cargowall/pkg/config"
	"github.com/code-cargo/cargowall/pkg/events"
)

// End to end, from the kernel's event to the job summary: a run whose only
// denied packets are ICMP port unreachables no process sent has nothing
// denied, and an owned echo request beside them still is.
func TestSummary_InboundICMPAnswerIsNotDenied(t *testing.T) {
	unowned := events.BpfBlockedEvent{
		IpVersion: 4, IpProto: unix.IPPROTO_ICMP, DstPort: unix.IPPROTO_ICMP,
		Flags:  events.BpfEventFlagICMP | events.BpfEventFlagICMPQuoted | events.BpfEventFlagICMPQuotedPorts,
		SrcIp:  0x0a010076, // 10.1.0.118
		DstIp:  0x22fe1adb, // 34.254.26.219
		SrcIp6: [16]byte{3, 3, unix.IPPROTO_UDP, 0, 34, 254, 26, 219, 10, 1, 0, 118, 0xa2, 0xa9, 0x14, 0xe9},
	}

	run := func(t *testing.T, evs ...events.BpfBlockedEvent) string {
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		auditLogger, err := events.NewAuditLogger(auditPath, false)
		require.NoError(t, err)
		cm := config.NewConfigManager()
		require.NoError(t, cm.LoadConfigFromRules(nil, config.ActionDeny))
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		for _, ev := range evs {
			events.ProcessEventForTest(ev, cm, auditLogger, logger)
		}
		require.NoError(t, auditLogger.Close())
		return summarize(t, auditPath)
	}

	out := run(t, unowned, unowned, unowned)
	assert.Contains(t, out, "No network events were logged during this workflow run.")
	assert.NotContains(t, out, "34.254.26.219")

	owned := unowned
	owned.DstIp = 0x41_6d_46_17 // 65.109.70.23
	owned.SrcIp6 = [16]byte{8}
	owned.Flags = events.BpfEventFlagICMP
	owned.Pid = 4242
	out = run(t, unowned, owned)
	assert.Contains(t, out, "| Protocols blocked | 1 |")
	assert.Contains(t, out, "65.109.70.23 (ICMP echo-request)")
	assert.NotContains(t, out, "34.254.26.219")
}

// summarize runs `cargowall summary` on an audit log and returns what it
// printed.
func summarize(t *testing.T, auditPath string) string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	stdout := os.Stdout
	os.Stdout = w
	runErr := (&cmd.SummaryCmd{AuditLog: auditPath, Steps: "[]"}).Run()
	os.Stdout = stdout
	require.NoError(t, w.Close())
	out, err := io.ReadAll(r)
	require.NoError(t, err)
	require.NoError(t, runErr)
	return string(out)
}
