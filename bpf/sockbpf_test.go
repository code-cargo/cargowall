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

package bpf

import (
	"log/slog"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/code-cargo/cargowall/internal/testenv"
	"github.com/code-cargo/cargowall/pkg/tc"
)

// loadSockObjectsSharing loads sockbpf on tcObjs's socket-owner maps, as
// cmd's attachICMPSenders does.
func loadSockObjectsSharing(t *testing.T, tcObjs *TcBpfObjects) *SockBpfObjects {
	t.Helper()
	spec, err := LoadSockBpf()
	require.NoError(t, err)
	shared, err := SockMapsFrom(spec, tcObjs)
	require.NoError(t, err)
	var objs SockBpfObjects
	require.NoError(t, spec.LoadAndAssign(&objs, &ebpf.CollectionOptions{MapReplacements: shared}))
	t.Cleanup(func() { objs.Close() })
	return &objs
}

// socketCookie opens a socket and returns it with its cookie.
func socketCookie(t *testing.T, family, typ, proto int) (int, uint64, error) {
	t.Helper()
	fd, err := unix.Socket(family, typ|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return -1, 0, err
	}
	t.Cleanup(func() { unix.Close(fd) })
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	require.NoError(t, err)
	return fd, cookie, nil
}

// A ping or raw socket created after the sock_create hook attached has its
// owner recorded, and a denied ICMP packet sent on it names that process;
// TCP and UDP sockets are left to the connect and sendmsg hooks, and a raw
// socket from before the attach stays unnamed.
func TestSockICMPOwner(t *testing.T) {
	requireBPF(t)
	tcObjs := loadBPFObjects(t)
	require.NoError(t, tcObjs.MapDefaultAction.Put(uint32(0), uint8(0))) // deny
	sockObjs := loadSockObjectsSharing(t, tcObjs)

	ns := newStepNetns(t)
	events, err := ringbuf.NewReader(tcObjs.MapEvents)
	require.NoError(t, err)
	t.Cleanup(func() { events.Close() })
	testenv.EnterNetns(t, ns)
	// A new network namespace allows ping sockets to no group ("1 0");
	// open them to root's here. /proc/sys/net is the opening thread's.
	require.NoError(t, os.WriteFile("/proc/sys/net/ipv4/ping_group_range", []byte("0 0"), 0o644))

	before, beforeCookie, err := socketCookie(t, unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	require.NoError(t, err)

	l, err := link.AttachCgroup(link.CgroupOptions{
		Path: "/sys/fs/cgroup", Attach: ebpf.AttachCGroupInetSockCreate, Program: sockObjs.CwCgSockIcmp,
	})
	if err != nil {
		t.Skipf("cannot attach cgroup/sock_create at the root cgroup: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	tcLink, err := tc.AttachEgress("d0", tcObjs.CwTcEgress, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	t.Cleanup(func() { tcLink.Close() })

	owner := func(cookie uint64) uint32 {
		var pid uint32
		if err := tcObjs.MapSockPid.Lookup(cookie, &pid); err != nil {
			return 0
		}
		return pid
	}
	self := uint32(os.Getpid())

	raw, rawCookie, err := socketCookie(t, unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	require.NoError(t, err)
	require.Equal(t, self, owner(rawCookie), "a raw ICMP socket's owner")
	_, raw6Cookie, err := socketCookie(t, unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_ICMPV6)
	require.NoError(t, err)
	require.Zero(t, owner(raw6Cookie), "a raw ICMPv6 socket is left out: ICMPv6 makes no event")
	_, raw6UDPCookie, err := socketCookie(t, unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_UDP)
	require.NoError(t, err)
	require.Equal(t, self, owner(raw6UDPCookie), "a raw IPv6 socket of another protocol keeps its owner")
	_, rawUDPCookie, err := socketCookie(t, unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_UDP)
	require.NoError(t, err)
	require.Equal(t, self, owner(rawUDPCookie), "any raw socket's owner")
	_, pingCookie, err := socketCookie(t, unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	require.NoError(t, err)
	require.Equal(t, self, owner(pingCookie), "a ping socket's owner")
	_, ping6Cookie, err := socketCookie(t, unix.AF_INET6, unix.SOCK_DGRAM, unix.IPPROTO_ICMPV6)
	require.NoError(t, err)
	require.Zero(t, owner(ping6Cookie), "an ICMPv6 ping socket is left out: ICMPv6 makes no event")
	_, udpCookie, err := socketCookie(t, unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_UDP)
	require.NoError(t, err)
	require.Zero(t, owner(udpCookie), "a UDP socket is the sendmsg hook's")
	_, tcpCookie, err := socketCookie(t, unix.AF_INET, unix.SOCK_STREAM, 0)
	require.NoError(t, err)
	require.Zero(t, owner(tcpCookie), "a TCP socket is the connect hook's")
	require.Zero(t, owner(beforeCookie), "a socket from before the attach stays unrecorded")

	echo := []byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0} // echo request, checksum included
	dst := &unix.SockaddrInet4{Addr: [4]byte{10, 99, 0, 50}}
	require.NoError(t, unix.Sendto(raw, echo, 0, dst))
	evt := readOneEvent(t, events)
	require.Equal(t, uint8(ipprotoICMP), evt.IpProto)
	require.Equal(t, uint8(eventFlagICMP|eventFlagICMPRawSock), evt.Flags&^eventFlagStepTier, "an AF_INET raw ICMP socket's packet")
	require.Equal(t, uint8(8), evt.SrcIp6[0], "echo request")
	require.Equal(t, self, evt.Pid, "the denied ICMP packet names its sender")

	require.NoError(t, unix.Sendto(before, echo, 0, dst))
	evt = readOneEvent(t, events)
	require.Zero(t, evt.Pid, "a socket from before the attach sends unnamed")

	// ICMP sent on a socket of another shape carries no raw-socket flag: an
	// IPPROTO_RAW socket writing its own IP header, and a ping socket.
	hdrincl, _, err := socketCookie(t, unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	require.NoError(t, err)
	ip := []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, ipprotoICMP, 0, 0, 0, 0, 0, 0, 10, 99, 0, 50}
	require.NoError(t, unix.Sendto(hdrincl, append(ip, echo...), 0, dst))
	evt = readOneEvent(t, events)
	require.Equal(t, uint8(8), evt.SrcIp6[0], "echo request")
	require.Zero(t, evt.Flags&eventFlagICMPRawSock, "an IPPROTO_RAW socket is not the kernel's ICMP socket's shape")
	ping, _, err := socketCookie(t, unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	require.NoError(t, err)
	// The drop comes back to a ping socket as ENOBUFS; the event is what counts.
	if err := unix.Sendto(ping, echo, 0, dst); err != nil {
		require.ErrorIs(t, err, unix.ENOBUFS)
	}
	evt = readOneEvent(t, events)
	require.Zero(t, evt.Flags&eventFlagICMPRawSock, "a ping socket is not the kernel's ICMP socket's shape")
	require.Equal(t, self, evt.Pid)
}

// sockbpf loads on tcbpf's maps whatever size they were loaded at: with step
// attribution off, cmd shrinks the step maps, map_task_nspid among them.
func TestSockMapsFromShrunkTc(t *testing.T) {
	requireBPF(t)
	spec, err := LoadTcBpf()
	require.NoError(t, err)
	for _, name := range []string{"map_task_step", "map_sock_step", "map_task_nspid"} {
		spec.Maps[name].MaxEntries = 64
	}
	var tcObjs TcBpfObjects
	require.NoError(t, spec.LoadAndAssign(&tcObjs, nil))
	t.Cleanup(func() { tcObjs.Close() })
	sock := loadSockObjectsSharing(t, &tcObjs)
	require.NotNil(t, sock.CwCgSockIcmp)
}

// The real case: a datagram arrives for a closed port and the kernel answers
// with a port unreachable. TC denies it, and its event carries the
// raw-socket flag (the kernel's ICMP socket is an AF_INET raw ICMP socket),
// type 3 code 3, the quoted datagram's ports, and no owner. The same shape
// sent from a raw socket made after the sock_create hook attached carries
// the flag too, and its owner.
func TestKernelICMPAnswerFlag(t *testing.T) {
	requireBPF(t)
	tcObjs := loadBPFObjects(t)
	require.NoError(t, tcObjs.MapDefaultAction.Put(uint32(0), uint8(0))) // deny
	sockObjs := loadSockObjectsSharing(t, tcObjs)
	l, err := link.AttachCgroup(link.CgroupOptions{
		Path: "/sys/fs/cgroup", Attach: ebpf.AttachCGroupInetSockCreate, Program: sockObjs.CwCgSockIcmp,
	})
	if err != nil {
		t.Skipf("cannot attach cgroup/sock_create at the root cgroup: %v", err)
	}
	t.Cleanup(func() { l.Close() })

	nsA, nsB := testenv.VethPair(t, "cwicmp")
	remote := testenv.UDPSocketIn(t, nsB, "10.98.0.2", 41641)
	events, err := ringbuf.NewReader(tcObjs.MapEvents)
	require.NoError(t, err)
	t.Cleanup(func() { events.Close() })
	testenv.EnterNetns(t, nsA)
	tcLink, err := tc.AttachEgress("vA", tcObjs.CwTcEgress, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	t.Cleanup(func() { tcLink.Close() })

	// From B to a closed port on A: A's kernel answers, out vA.
	require.NoError(t, unix.Sendto(remote, []byte("probe"), 0, &unix.SockaddrInet4{Port: 33333, Addr: [4]byte{10, 98, 0, 1}}))
	evt := readOneEvent(t, events)
	require.Equal(t, uint8(ipprotoICMP), evt.IpProto)
	require.Equal(t, uint8(eventFlagICMP|eventFlagICMPRawSock), evt.Flags&^eventFlagStepTier)
	require.Equal(t, icmpDetail{3, 3, unix.IPPROTO_UDP, quotedAll, "10.98.0.2", "10.98.0.1", 41641, 33333}, decodeICMPDetail(evt.SrcIp6))
	require.Zero(t, evt.Pid, "the kernel's socket has no owner")
	require.Zero(t, evt.StepOrdinal)

	// The same shape from a process's raw socket.
	raw, _, err := socketCookie(t, unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	require.NoError(t, err)
	quote := quoted(unix.IPPROTO_UDP, "10.98.0.2", "10.98.0.1", 5, 0, ports(41641, 33333))
	msg := append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, quote...)
	require.NoError(t, unix.Sendto(raw, msg, 0, &unix.SockaddrInet4{Addr: [4]byte{10, 98, 0, 2}}))
	evt = readOneEvent(t, events)
	require.Equal(t, uint8(eventFlagICMPRawSock), evt.Flags&eventFlagICMPRawSock, "a process's raw ICMP socket has the same shape")
	require.Equal(t, uint8(3), evt.SrcIp6[0])
	require.Equal(t, uint32(os.Getpid()), evt.Pid, "but an owner")
}
