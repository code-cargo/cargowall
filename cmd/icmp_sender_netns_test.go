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
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/code-cargo/cargowall/bpf"
	"github.com/code-cargo/cargowall/pkg/config"
	"github.com/code-cargo/cargowall/pkg/events"
	"github.com/code-cargo/cargowall/pkg/procfs"
	"github.com/code-cargo/cargowall/pkg/tc"
)

// The real case end to end: a datagram arrives for a closed port, the
// kernel answers with a port unreachable that TC denies, and the daemon's
// own pipeline (the sock_create hook attached, the ring-buffer reader, the
// audit log) drops it with an Info line and no audit record. The same shape
// from a raw socket a process opened after the attach is a protocol block
// naming that process.
func TestKernelICMPAnswerNotDeniedNetns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for BPF and network namespaces; covered by the sudo test pass")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs iproute2's ip")
	}
	_ = rlimit.RemoveMemlock()

	var objs bpf.TcBpfObjects
	require.NoError(t, bpf.LoadTcBpfObjects(&objs, nil))
	t.Cleanup(func() { objs.Close() })
	require.NoError(t, objs.MapDefaultAction.Put(uint32(0), uint8(0))) // deny

	var log syncBuffer
	logger := slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelInfo}))
	detach := attachICMPSenders(&objs, "/sys/fs/cgroup", logger)
	t.Cleanup(detach)
	require.NotContains(t, log.String(), "will not be named", "the hook attached")

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLogger, err := events.NewAuditLogger(auditPath, false)
	require.NoError(t, err)
	t.Cleanup(func() { auditLogger.Close() })
	cm := config.NewConfigManager()
	require.NoError(t, cm.LoadConfigFromRules(nil, config.ActionDeny))
	rd, err := ringbuf.NewReader(objs.MapEvents)
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		events.ProcessBlockedEvents(rd, cm, nil, auditLogger, nil, nil, logger, nil)
	}()
	t.Cleanup(func() { rd.Close(); <-done })

	nsA, nsB := vethPairNetns(t)
	remote := udpSocketInNetns(t, nsB, "10.98.0.2", 41641)
	f, err := os.Open("/run/netns/" + nsA)
	require.NoError(t, err)
	defer f.Close()
	runtime.LockOSThread() // never unlocked: the thread exits with the test
	require.NoError(t, unix.Setns(int(f.Fd()), unix.CLONE_NEWNET))
	tcLink, err := tc.AttachEgress("vA", objs.CwTcEgress, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	t.Cleanup(func() { tcLink.Close() })

	// From B to a closed port on A: A's kernel answers.
	require.NoError(t, unix.Sendto(remote, []byte("probe"), 0, &unix.SockaddrInet4{Port: 33333, Addr: [4]byte{10, 98, 0, 1}}))
	require.Eventually(t, func() bool {
		return strings.Contains(log.String(), `msg="ICMP reply to inbound traffic dropped"`)
	}, 5*time.Second, 20*time.Millisecond, log.String())
	line := log.String()
	assert.Contains(t, line, `dst_ip=10.98.0.2 kind=error icmp_type=3 icmp_code=3 icmp=port-unreachable triggered_by="UDP 10.98.0.2:41641 -> 10.98.0.1:33333" denial=false`)
	assert.NotContains(t, line, "Protocol blocked")

	// The same shape from a process's raw socket, made after the attach.
	raw, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	require.NoError(t, err)
	defer unix.Close(raw)
	quote := make([]byte, 28)
	quote[0], quote[9] = 0x45, unix.IPPROTO_UDP
	copy(quote[12:16], []byte{10, 98, 0, 2})
	copy(quote[16:20], []byte{10, 98, 0, 1})
	quote[20], quote[21], quote[22], quote[23] = 0xa2, 0xa9, 0x82, 0x35 // 41641 -> 33333
	require.NoError(t, unix.Sendto(raw, append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, quote...), 0, &unix.SockaddrInet4{Addr: [4]byte{10, 98, 0, 2}}))
	var records []events.AuditEvent
	require.Eventually(t, func() bool {
		records = readAuditFile(t, auditPath)
		return len(records) > 0
	}, 5*time.Second, 20*time.Millisecond)
	require.Len(t, records, 1, "only the process's packet is a denial")
	r := records[0]
	assert.Equal(t, events.EventProtocolBlocked, r.EventType)
	assert.Equal(t, "10.98.0.2", r.DstIP)
	require.NotNil(t, r.ICMP)
	assert.Equal(t, "port-unreachable", r.ICMP.Name)
	assert.Equal(t, uint32(os.Getpid()), r.PID)
	assert.Equal(t, procfs.Comm(os.Getpid()), r.Process)
}

// readAuditFile reads an audit log's records.
func readAuditFile(t *testing.T, path string) []events.AuditEvent {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	var out []events.AuditEvent
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e events.AuditEvent
		require.NoError(t, json.Unmarshal(sc.Bytes(), &e))
		out = append(out, e)
	}
	return out
}

// vethPairNetns makes two named network namespaces joined by a veth pair:
// vA at 10.98.0.1/24 in the first, vB at 10.98.0.2/24 in the second. It
// skips where the kernel has no veth.
func vethPairNetns(t *testing.T) (a, b string) {
	t.Helper()
	a, b = fmt.Sprintf("cwcmdicmpa-%d", os.Getpid()), fmt.Sprintf("cwcmdicmpb-%d", os.Getpid())
	for _, ns := range []string{a, b} {
		_ = exec.Command("ip", "netns", "del", ns).Run()
		out, err := exec.Command("ip", "netns", "add", ns).CombinedOutput()
		require.NoError(t, err, "%s", out)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	}
	if out, err := exec.Command("ip", "-n", a, "link", "add", "vA", "type", "veth", "peer", "name", "vB", "netns", b).CombinedOutput(); err != nil {
		t.Skipf("no veth here: %s", out)
	}
	for _, args := range [][]string{
		{"-n", a, "addr", "add", "10.98.0.1/24", "dev", "vA"},
		{"-n", b, "addr", "add", "10.98.0.2/24", "dev", "vB"},
		{"-n", a, "link", "set", "vA", "up"},
		{"-n", b, "link", "set", "vB", "up"},
		{"-n", a, "link", "set", "lo", "up"},
		{"-n", b, "link", "set", "lo", "up"},
	} {
		out, err := exec.Command("ip", args...).CombinedOutput()
		require.NoError(t, err, "ip %v: %s", args, out)
	}
	return a, b
}

// udpSocketInNetns opens a UDP socket bound to bind:port inside the named
// network namespace, on a thread that enters it and then dies with it.
func udpSocketInNetns(t *testing.T, ns, bind string, port int) int {
	t.Helper()
	type result struct {
		fd  int
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread exits in the namespace's stead
		f, err := os.Open("/run/netns/" + ns)
		if err != nil {
			ch <- result{-1, err}
			return
		}
		defer f.Close()
		if err := unix.Setns(int(f.Fd()), unix.CLONE_NEWNET); err != nil {
			ch <- result{-1, err}
			return
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err == nil {
			err = unix.Bind(fd, &unix.SockaddrInet4{Port: port, Addr: netip.MustParseAddr(bind).As4()})
		}
		ch <- result{fd, err}
	}()
	r := <-ch
	require.NoError(t, r.err)
	t.Cleanup(func() { unix.Close(r.fd) })
	return r.fd
}
