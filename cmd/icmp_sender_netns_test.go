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
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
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
	objs      *bpf.TcBpfObjects
	nsA, nsB  string
}

func newICMPPipeline(t *testing.T, shape podenv.Shape, audit bool) *icmpPipeline {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root for BPF and network namespaces; covered by the sudo test pass")
	}
	_ = rlimit.RemoveMemlock()
	// Into A first: the on-link watch, like the TC attach, is the calling
	// thread's namespace's.
	nsA, nsB := testenv.VethPair(t, "cwcmdicmp")
	testenv.EnterNetns(t, nsA)

	var objs bpf.TcBpfObjects
	require.NoError(t, bpf.LoadTcBpfObjects(&objs, nil))
	t.Cleanup(func() { objs.Close() })
	require.NoError(t, objs.MapDefaultAction.Put(uint32(0), uint8(0))) // deny
	if audit {
		require.NoError(t, objs.MapAuditMode.Put(uint32(0), uint8(1))) // pass, and report
	}

	p := &icmpPipeline{log: &syncBuffer{}, auditPath: filepath.Join(t.TempDir(), "audit.jsonl"), objs: &objs, nsA: nsA, nsB: nsB}
	logger := slog.New(slog.NewTextHandler(p.log, &slog.HandlerOptions{Level: slog.LevelInfo}))
	senders := attachICMPSenders(&objs, shape, "vA", logger)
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

	p.remote = testenv.UDPSocketIn(t, nsB, "10.98.0.2", 41641)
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

// ICMPv6 egress, live, over a veth pair with global addresses and a deny
// default. Neighbour discovery keeps working both ways (A's advertisement
// to B's global address is on the link) also after the neighbour entries
// are forced stale and re-confirmed by unicast probes, so a TCP connection
// the rules allow works throughout; ping -6 to an address no rule allows is
// blocked and the event names ping, to an allowed one it passes; the
// kernel's port unreachable is not reported, the same from a raw socket is.
func TestICMPv6EgressNetns(t *testing.T) {
	p := newICMPPipeline(t, hostShape, false)
	require.Contains(t, p.log.String(), "prefixes=2001:db8:98::/64", "the uplink's on-link prefix, watched")
	run := func(name string, args ...string) {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		require.NoError(t, err, "%s %v: %s", name, args, out)
	}
	// B is allowed TCP 8080 and ICMP; 2001:db8:99::/64, behind B, nothing.
	peer := [16]byte(netip.MustParseAddr("2001:db8:98::2").As16())
	key := bpf.RuleKeyV6(bpf.PolicyJob, 128, peer)
	require.NoError(t, p.objs.MapCidrsV6.Put(key, bpf.TcBpfLpmVal{Action: 1, PortSpecific: 1}))
	require.NoError(t, p.objs.MapPortsV6.Put(bpf.RulePortKeyV6(bpf.PolicyJob, peer, 8080, unix.IPPROTO_TCP, 0), bpf.TcBpfPortVal{Action: 1}))
	require.NoError(t, p.objs.MapPortsV6.Put(bpf.RulePortKeyV6(bpf.PolicyJob, peer, 0, unix.IPPROTO_ICMP, 0), bpf.TcBpfPortVal{Action: 1}))
	run("ip", "-6", "route", "add", "2001:db8:99::/64", "via", "2001:db8:98::2", "dev", "vA")
	// Probe a stale entry after 1 s rather than 5.
	require.NoError(t, os.WriteFile("/proc/sys/net/ipv6/neigh/vA/delay_first_probe_time", []byte("1"), 0o644))
	run("ip", "netns", "exec", p.nsB, "sh", "-c", "echo 1 > /proc/sys/net/ipv6/neigh/vB/delay_first_probe_time")

	// A second address of B's that no rule allows anything to.
	run("ip", "-n", p.nsB, "-6", "addr", "add", "2001:db8:98::3/64", "dev", "vB", "nodad")
	testenv.TCPListenerIn(t, p.nsB, "[2001:db8:98::2]:8080")
	conn, err := net.DialTimeout("tcp", "[2001:db8:98::2]:8080", 5*time.Second)
	require.NoError(t, err, "a TCP connection the rules allow: each side resolved the other")
	defer conn.Close()
	echo := func(msg string) {
		t.Helper()
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		_, err := conn.Write([]byte(msg))
		require.NoError(t, err)
		buf := make([]byte, len(msg))
		_, err = io.ReadFull(conn, buf)
		require.NoError(t, err)
		require.Equal(t, msg, string(buf))
	}
	echo("first")

	// Forced stale on both sides: the next traffic re-confirms each entry
	// by a unicast solicitation, answered by a unicast advertisement to the
	// neighbour's global address.
	run("ip", "-6", "neigh", "change", "2001:db8:98::2", "dev", "vA", "nud", "stale")
	run("ip", "-n", p.nsB, "-6", "neigh", "change", "2001:db8:98::1", "dev", "vB", "nud", "stale")
	echo("after stale")
	time.Sleep(4 * time.Second) // past the first probe and its answer, short of failing
	state := func(ns ...string) string {
		args := append(ns, "-6", "neigh", "show")
		out, err := exec.Command("ip", args...).CombinedOutput()
		require.NoError(t, err, "%s", out)
		return string(out)
	}
	assert.Contains(t, state("-n", p.nsB), "2001:db8:98::1 dev vB lladdr", "B still resolves A")
	assert.NotContains(t, state("-n", p.nsB), "FAILED")
	assert.NotContains(t, state(), "FAILED")
	echo("after the probes")

	// Named namespaces, never the calling thread's: Eventually runs its
	// condition on a goroutine of its own, outside A.
	reachable := func(ns []string, addr string) bool {
		out, err := exec.Command("ip", append(ns, "-6", "neigh", "show", addr)...).CombinedOutput()
		return err == nil && strings.Contains(string(out), "REACHABLE")
	}
	// B's unicast probe of A from ::3, which no rule allows anything to:
	// A's advertisement in answer passes only because ::3 is on A's link.
	// (No TCP here: a connection's acknowledgements would confirm the entry
	// with no probe at all.)
	run("ip", "-n", p.nsB, "-6", "neigh", "change", "2001:db8:98::1", "dev", "vB", "nud", "stale")
	_ = exec.Command("ip", "netns", "exec", p.nsB, "ping", "-6", "-c1", "-W1", "-I", "2001:db8:98::3", "2001:db8:98::1").Run()
	require.Eventually(t, func() bool { return reachable([]string{"-n", p.nsB}, "2001:db8:98::1") }, 5*time.Second, 100*time.Millisecond,
		"B's unicast probe of A answered: %s", state("-n", p.nsB))

	// A gateway outside every prefix of A's, B's /128 2001:db8:60::1, is a
	// neighbour: A's unicast probe of it passes once its entry goes stale.
	run("ip", "-n", p.nsB, "-6", "addr", "add", "2001:db8:60::1/128", "dev", "vB", "nodad")
	run("ip", "-6", "route", "add", "2001:db8:70::/64", "via", "2001:db8:60::1", "dev", "vA", "onlink")
	gw := bpf.TcBpfOnlinkKeyV6{Prefixlen: 128, Ip: netip.MustParseAddr("2001:db8:60::1").As16()}
	require.Eventually(t, func() bool {
		var v uint8
		return p.objs.MapOnlinkV6.Lookup(gw, &v) == nil
	}, 5*time.Second, 20*time.Millisecond, "the gateway on the link")
	toGateway := func() {
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		require.NoError(t, err)
		defer unix.Close(fd)
		_ = unix.Sendto(fd, []byte("x"), 0, &unix.SockaddrInet6{Port: 9, Addr: netip.MustParseAddr("2001:db8:70::5").As16()})
	}
	toGateway()
	require.Eventually(t, func() bool { return reachable([]string{"-n", p.nsA}, "2001:db8:60::1") }, 5*time.Second, 100*time.Millisecond, "resolved: %s", state())
	run("ip", "-6", "neigh", "change", "2001:db8:60::1", "dev", "vA", "nud", "stale")
	toGateway()
	require.Eventually(t, func() bool { return reachable([]string{"-n", p.nsA}, "2001:db8:60::1") }, 5*time.Second, 100*time.Millisecond,
		"A's unicast probe of the gateway answered: %s", state())
	blocks := func(recs []events.AuditEvent) []events.AuditEvent {
		var out []events.AuditEvent
		for _, r := range recs {
			if r.EventType == events.EventProtocolBlocked {
				out = append(out, r)
			}
		}
		return out
	}
	recs, err := readAuditFile(p.auditPath)
	require.NoError(t, err)
	require.Empty(t, blocks(recs), "neighbour discovery on the link reports nothing")
	allowed := len(recs) // the connection's allowed SYN

	// ping -6 to an address no rule allows: blocked, the event names ping.
	// (ping may send again: the drop comes back to it as ENOBUFS.)
	_ = exec.Command("ping", "-6", "-c1", "-W1", "2001:db8:99::1").Run()
	recs = blocks(p.records(t, allowed+1))
	require.NotEmpty(t, recs)
	for _, r := range recs {
		assert.Equal(t, "ICMPv6", r.Protocol)
		assert.Equal(t, "2001:db8:99::1", r.DstIP)
		require.NotNil(t, r.ICMP)
		assert.Equal(t, "echo-request", r.ICMP.Name)
		assert.Equal(t, "ping", r.Process)
	}
	pings := len(recs)

	// To an allowed one it passes.
	run("ping", "-6", "-c1", "-W2", "2001:db8:98::2")

	// The kernel's port unreachable to an address of B's no rule allows
	// (::2 is allowed ICMP), and not yet answered (the first answer to an
	// address is the one logged at Info): dropped, not reported.
	run("ip", "-n", p.nsB, "-6", "addr", "add", "2001:db8:98::4/64", "dev", "vB", "nodad")
	udp := testenv.UDPSocketIn(t, p.nsB, "2001:db8:98::4", 41641)
	require.NoError(t, unix.Sendto(udp, []byte("probe"), 0, &unix.SockaddrInet6{Port: 33333, Addr: [16]byte(netip.MustParseAddr("2001:db8:98::1").As16())}))
	require.Eventually(t, func() bool {
		return strings.Contains(p.log.String(), `dst_ip=2001:db8:98::4 kind=error icmp_type=1 icmp_code=4 icmp=port-unreachable triggered_by="UDP port 41641 -> port 33333"`)
	}, 5*time.Second, 20*time.Millisecond, p.log.String())

	// The same shape from a process's raw socket, to an address no rule
	// allows: reported, naming the process.
	raw, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6)
	require.NoError(t, err)
	defer unix.Close(raw)
	quote := make([]byte, 48)
	quote[0], quote[6] = 0x60, unix.IPPROTO_UDP
	// The drop comes back to the sender as ENOBUFS; the event is what counts.
	if err := unix.Sendto(raw, append([]byte{1, 4, 0, 0, 0, 0, 0, 0}, quote...), 0,
		&unix.SockaddrInet6{Addr: [16]byte(netip.MustParseAddr("2001:db8:99::1").As16())}); err != nil {
		require.ErrorIs(t, err, unix.ENOBUFS)
	}
	recs = blocks(p.records(t, allowed+pings+1))
	require.Len(t, recs, pings+1, "the pings and the raw socket's error; not the kernel's")
	last := recs[pings]
	assert.Equal(t, "port-unreachable", last.ICMP.Name)
	assert.Equal(t, uint32(os.Getpid()), last.PID)
	for _, r := range recs {
		assert.NotContains(t, []string{"2001:db8:98::3", "2001:db8:98::4"}, r.DstIP, "the kernel's answers to B are not reported")
	}
}

// With the on-link map missing the neighbour (here emptied; a zero-length
// route or a gap does the same), the kernel's unicast probe of a host
// allowed TCP alone is judged and denied: dropped, not reported, since no
// job sent it; and the connection still works, the neighbour re-resolved by
// multicast.
func TestICMPv6NeighbourProbeOffLinkNetns(t *testing.T) {
	p := newICMPPipeline(t, hostShape, false)
	run := func(name string, args ...string) {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		require.NoError(t, err, "%s %v: %s", name, args, out)
	}
	peer := [16]byte(netip.MustParseAddr("2001:db8:98::2").As16())
	key := bpf.RuleKeyV6(bpf.PolicyJob, 128, peer)
	require.NoError(t, p.objs.MapCidrsV6.Put(key, bpf.TcBpfLpmVal{Action: 1, PortSpecific: 1}))
	require.NoError(t, p.objs.MapPortsV6.Put(bpf.RulePortKeyV6(bpf.PolicyJob, peer, 8080, unix.IPPROTO_TCP, 0), bpf.TcBpfPortVal{Action: 1}))
	link := netip.MustParsePrefix("2001:db8:98::/64")
	require.NoError(t, p.objs.MapOnlinkV6.Delete(bpf.TcBpfOnlinkKeyV6{Prefixlen: uint32(link.Bits()), Ip: link.Addr().As16()}))
	require.NoError(t, os.WriteFile("/proc/sys/net/ipv6/neigh/vA/delay_first_probe_time", []byte("1"), 0o644))

	testenv.TCPListenerIn(t, p.nsB, "[2001:db8:98::2]:8080")
	conn, err := net.DialTimeout("tcp", "[2001:db8:98::2]:8080", 5*time.Second)
	require.NoError(t, err, "resolved by multicast")
	defer conn.Close()

	// Stale, then traffic with no acknowledgement to confirm it: a UDP
	// datagram, itself denied. The kernel probes ::2 by unicast.
	run("ip", "-6", "neigh", "change", "2001:db8:98::2", "dev", "vA", "nud", "stale")
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(fd)
	_ = unix.Sendto(fd, []byte("x"), 0, &unix.SockaddrInet6{Port: 9999, Addr: peer})
	require.Eventually(t, func() bool {
		return strings.Contains(p.log.String(), `msg="ICMPv6 neighbour discovery to a destination off the link dropped"`)
	}, 5*time.Second, 20*time.Millisecond, p.log.String())
	assert.Contains(t, p.log.String(), "dst_ip=2001:db8:98::2 kind=neighbour-discovery icmp_type=135")

	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = conn.Write([]byte("still"))
	require.NoError(t, err)
	buf := make([]byte, 5)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err, "the connection still works")

	recs, err := readAuditFile(p.auditPath)
	require.NoError(t, err)
	for _, r := range recs {
		assert.NotEqual(t, "ICMPv6", r.Protocol, "the kernel's probe is not a denial: %+v", r)
	}
}
