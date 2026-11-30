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
	"bufio"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/code-cargo/cargowall/bpf"
	"github.com/code-cargo/cargowall/internal/testenv"
	"github.com/code-cargo/cargowall/pkg/config"
	"github.com/code-cargo/cargowall/pkg/events"
	"github.com/code-cargo/cargowall/pkg/podenv"
	"github.com/code-cargo/cargowall/pkg/procfs"
	"github.com/code-cargo/cargowall/pkg/tc"
)

// icmpPipeline is the daemon's ICMP path in a scratch pair of network
// namespaces: TC on vA (10.98.0.1) denying everything, the sock_create hook
// attached for shape, the ring-buffer reader writing the audit log. remote
// is a UDP socket in the far namespace, bound to 10.98.0.2:41641.
type icmpPipeline struct {
	log       *syncBuffer
	auditPath string
	remote    int
}

func newICMPPipeline(t *testing.T, shape podenv.Shape, audit bool) *icmpPipeline {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root for BPF and network namespaces; covered by the sudo test pass")
	}
	_ = rlimit.RemoveMemlock()

	var objs bpf.TcBpfObjects
	require.NoError(t, bpf.LoadTcBpfObjects(&objs, nil))
	t.Cleanup(func() { objs.Close() })
	require.NoError(t, objs.MapDefaultAction.Put(uint32(0), uint8(0))) // deny
	if audit {
		require.NoError(t, objs.MapAuditMode.Put(uint32(0), uint8(1))) // pass, and report
	}

	p := &icmpPipeline{log: &syncBuffer{}, auditPath: filepath.Join(t.TempDir(), "audit.jsonl")}
	logger := slog.New(slog.NewTextHandler(p.log, &slog.HandlerOptions{Level: slog.LevelInfo}))
	senders := attachICMPSenders(&objs, shape, logger)
	t.Cleanup(senders.Close)
	if strings.Contains(p.log.String(), "will not be named") {
		testenv.SkipUnlessStrict(t, "the ping and raw socket hook did not load or attach here: %s", p.log.String())
	}

	auditLogger, err := events.NewAuditLogger(p.auditPath, false)
	require.NoError(t, err)
	t.Cleanup(func() { auditLogger.Close() })
	cm := config.NewConfigManager()
	require.NoError(t, cm.LoadConfigFromRules(nil, config.ActionDeny))
	cm.SetAuditMode(audit)
	rd, err := ringbuf.NewReader(objs.MapEvents)
	require.NoError(t, err)
	senders.runReader(rd, cm, nil, auditLogger, nil, nil, logger, nil)
	// Cleanups run last first: the reader is closed, then senders.Close
	// waits for it to return, as startCargoWall's defers do.
	t.Cleanup(func() { rd.Close() })

	nsA, nsB := testenv.VethPair(t, "cwcmdicmp")
	p.remote = testenv.UDPSocketIn(t, nsB, "10.98.0.2", 41641)
	testenv.EnterNetns(t, nsA)
	tcLink, err := tc.AttachEgress("vA", objs.CwTcEgress, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	t.Cleanup(func() { tcLink.Close() })
	return p
}

// probeClosedPort sends a datagram from the far namespace to a closed port
// on vA, which A's kernel answers with a port unreachable.
func (p *icmpPipeline) probeClosedPort(t *testing.T) {
	t.Helper()
	require.NoError(t, unix.Sendto(p.remote, []byte("probe"), 0, &unix.SockaddrInet4{Port: 33333, Addr: [4]byte{10, 98, 0, 1}}))
}

// records waits for the audit log to hold n records, and returns them.
func (p *icmpPipeline) records(t *testing.T, n int) []events.AuditEvent {
	t.Helper()
	// The condition runs off the test goroutine: it may not fail the test,
	// and a line the logger is still writing doesn't parse yet.
	var got []events.AuditEvent
	require.Eventually(t, func() bool {
		recs, err := readAuditFile(p.auditPath)
		if err != nil {
			return false
		}
		got = recs
		return len(got) >= n
	}, 5*time.Second, 20*time.Millisecond)
	recs, err := readAuditFile(p.auditPath)
	require.NoError(t, err)
	require.Len(t, recs, len(got))
	return recs
}

// hostShape is a runner VM's: the hook at the machine's root sees every socket.
var hostShape = podenv.Shape{CgroupNS: podenv.CgroupNSHost, PidNS: podenv.PidNSHost, CgroupPath: "/", CgroupMount: podenv.CgroupMountOurs}

// The real case end to end: a datagram arrives for a closed port, the
// kernel answers with a port unreachable that TC denies, and the daemon's
// own pipeline drops it with an Info line and no audit record. The same
// shape from a raw socket a process opened after the attach is a protocol
// block naming that process.
func TestKernelICMPAnswerNotDeniedNetns(t *testing.T) {
	p := newICMPPipeline(t, hostShape, false)

	p.probeClosedPort(t)
	require.Eventually(t, func() bool {
		return strings.Contains(p.log.String(), `msg="ICMP reply to inbound traffic dropped"`)
	}, 5*time.Second, 20*time.Millisecond, p.log.String())
	line := p.log.String()
	assert.Contains(t, line, `dst_ip=10.98.0.2 kind=error icmp_type=3 icmp_code=3 icmp=port-unreachable triggered_by="UDP 10.98.0.2:41641 -> 10.98.0.1:33333" denial=false`)
	assert.NotContains(t, line, "Protocol blocked")

	raw, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	require.NoError(t, err)
	defer unix.Close(raw)
	quote := make([]byte, 28)
	quote[0], quote[9] = 0x45, unix.IPPROTO_UDP
	copy(quote[12:16], []byte{10, 98, 0, 2})
	copy(quote[16:20], []byte{10, 98, 0, 1})
	quote[20], quote[21], quote[22], quote[23] = 0xa2, 0xa9, 0x82, 0x35 // 41641 -> 33333
	require.NoError(t, unix.Sendto(raw, append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, quote...), 0, &unix.SockaddrInet4{Addr: [4]byte{10, 98, 0, 2}}))
	records := p.records(t, 1)
	require.Len(t, records, 1, "only the process's packet is a denial")
	r := records[0]
	assert.Equal(t, events.EventProtocolBlocked, r.EventType)
	assert.Equal(t, "10.98.0.2", r.DstIP)
	require.NotNil(t, r.ICMP)
	assert.Equal(t, "port-unreachable", r.ICMP.Name)
	assert.Equal(t, uint32(os.Getpid()), r.PID)
	assert.Equal(t, procfs.Comm(os.Getpid()), r.Process)
}

// Where the hook may not see every socket that sends through this TC hook
// (a private cgroup namespace), owners are still recorded but nothing is
// demoted: the kernel's own answer is a protocol block, and the Info line
// says why.
func TestKernelICMPAnswerScopedShapeNetns(t *testing.T) {
	p := newICMPPipeline(t, podenv.Shape{CgroupNS: podenv.CgroupNSPrivate, CgroupPath: "/", CgroupMount: podenv.CgroupMountOurs}, false)
	assert.Contains(t, p.log.String(), `msg="ICMP senders are named, but every denied ICMP packet is reported as a block`)
	assert.Contains(t, p.log.String(), "private cgroup namespace")

	p.probeClosedPort(t)
	records := p.records(t, 1)
	require.Len(t, records, 1)
	r := records[0]
	assert.Equal(t, events.EventProtocolBlocked, r.EventType)
	require.NotNil(t, r.ICMP)
	assert.Equal(t, "port-unreachable", r.ICMP.Name)
	assert.Zero(t, r.PID, "the kernel's own socket")
	assert.NotContains(t, p.log.String(), "ICMP reply to inbound traffic dropped")
}

// Under an auditing policy the kernel's answer passes, and is not reported
// either (the owner's decision, 2026-11-30): no would-block record, and a
// line that says it passed.
func TestKernelICMPAnswerAuditModeNetns(t *testing.T) {
	p := newICMPPipeline(t, hostShape, true)
	p.probeClosedPort(t)
	require.Eventually(t, func() bool {
		return strings.Contains(p.log.String(), `msg="ICMP reply to inbound traffic passed (audit mode)"`)
	}, 5*time.Second, 20*time.Millisecond, p.log.String())
	assert.NotContains(t, p.log.String(), "Protocol would be blocked")
	assert.NotContains(t, p.log.String(), "inbound traffic dropped")
	recs, err := readAuditFile(p.auditPath)
	require.NoError(t, err)
	assert.Empty(t, recs, "no would-block record")
}

// readAuditFile reads an audit log's records.
func readAuditFile(path string) ([]events.AuditEvent, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []events.AuditEvent
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e events.AuditEvent
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, sc.Err()
}
