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
	"encoding/binary"
	"net"
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The EVENT_FLAG_ICMP* bits (tcbpf.c).
const (
	eventFlagStepTier    = 0x2 // EVENT_FLAG_STEP_TIER: which tier answered, not what the packet was
	eventFlagICMP        = 0x4
	eventFlagICMPRawSock = 0x8
)

// The icmp_detail.quoted bits (ICMP_QUOTED* in tcbpf.c).
const (
	quotedAddrs = 0x1               // protocol and addresses
	quotedAll   = quotedAddrs | 0x2 // and ports
)

// craftICMP is an IPv4 ICMP packet from 192.168.1.100 to dst: an 8-byte ICMP
// header of typ and code, then body; outerFrag is the outer header's flags
// and fragment offset field.
func craftICMP(dst string, typ, code uint8, body []byte, outerFrag uint16) []byte {
	icmp := append([]byte{typ, code, 0, 0, 0, 0, 0, 0}, body...)
	ip := craftIPv4Header(dst, ipprotoICMP, len(icmp))
	binary.BigEndian.PutUint16(ip[6:8], outerFrag)
	return append(append(craftEthHeader(ethPIP), ip...), icmp...)
}

// quoted is the packet an ICMP error quotes: an IPv4 header of ihl words
// (options zeroed; at least 20 bytes), from src to dst, with protocol proto and the fragment
// field frag, followed by l4 (its first bytes).
func quoted(proto uint8, src, dst string, ihl int, frag uint16, l4 []byte) []byte {
	h := make([]byte, max(ihl*4, 20)) // a bad IHL still carries a full header
	h[0] = 0x40 | byte(ihl)
	binary.BigEndian.PutUint16(h[2:4], uint16(len(h)+len(l4)+100))
	binary.BigEndian.PutUint16(h[6:8], frag)
	h[8] = 61
	h[9] = proto
	copy(h[12:16], net.ParseIP(src).To4())
	copy(h[16:20], net.ParseIP(dst).To4())
	return append(h, l4...)
}

// ports are the first 8 bytes of a TCP or UDP header from sport to dport.
func ports(sport, dport uint16) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	return b
}

// icmpDetail is struct icmp_detail as it rides in an event's src_ip6.
type icmpDetail struct {
	Type, Code, QuotedProto, Quoted uint8
	QuotedSrc, QuotedDst            string
	QuotedSport, QuotedDport        uint16
}

func decodeICMPDetail(b [16]byte) icmpDetail {
	return icmpDetail{
		Type: b[0], Code: b[1], QuotedProto: b[2], Quoted: b[3],
		QuotedSrc:   net.IP(b[4:8]).String(),
		QuotedDst:   net.IP(b[8:12]).String(),
		QuotedSport: binary.BigEndian.Uint16(b[12:14]),
		QuotedDport: binary.BigEndian.Uint16(b[14:16]),
	}
}

// A denied ICMPv4 packet's event says what it was: type and code, and for an
// error the packet it quotes, as far as it could be read. The verdict is the
// same with or without the detail.
func TestTcEgressICMPDetail(t *testing.T) {
	objs := loadBPFObjects(t)
	setupTestRules(t, objs)
	rd, err := ringbuf.NewReader(objs.MapEvents)
	require.NoError(t, err)
	defer rd.Close()

	const remote, local = "203.0.113.7", "192.168.1.100"
	udpQuote := quoted(unix.IPPROTO_UDP, remote, local, 5, 0, ports(41641, 5353))
	zeroQuoted := icmpDetail{QuotedSrc: "0.0.0.0", QuotedDst: "0.0.0.0"}
	for _, tc := range []struct {
		name      string
		packet    []byte
		wantFlags uint8
		want      icmpDetail
	}{
		{
			"echo request", craftICMP("93.184.216.34", 8, 0, nil, 0),
			eventFlagICMP,
			icmpDetail{Type: 8, QuotedSrc: "0.0.0.0", QuotedDst: "0.0.0.0"},
		},
		{
			"echo reply", craftICMP("93.184.216.34", 0, 0, nil, 0),
			eventFlagICMP, zeroQuoted,
		},
		{
			"port unreachable quoting UDP", craftICMP(remote, 3, 3, udpQuote, 0),
			eventFlagICMP,
			icmpDetail{3, 3, unix.IPPROTO_UDP, quotedAll, remote, local, 41641, 5353},
		},
		{
			"port unreachable quoting TCP", craftICMP(remote, 3, 3, quoted(unix.IPPROTO_TCP, remote, local, 5, 0, ports(443, 50000)), 0),
			eventFlagICMP,
			icmpDetail{3, 3, unix.IPPROTO_TCP, quotedAll, remote, local, 443, 50000},
		},
		{
			"quoted header with options", craftICMP(remote, 11, 0, quoted(unix.IPPROTO_UDP, remote, local, 7, 0, ports(33434, 33435)), 0),
			eventFlagICMP,
			icmpDetail{11, 0, unix.IPPROTO_UDP, quotedAll, remote, local, 33434, 33435},
		},
		{
			"quoted non-first fragment: no ports", craftICMP(remote, 3, 3, quoted(unix.IPPROTO_UDP, remote, local, 5, 0x0010, ports(1, 2)), 0),
			eventFlagICMP,
			icmpDetail{3, 3, unix.IPPROTO_UDP, quotedAddrs, remote, local, 0, 0},
		},
		{
			"quoted ICMP: no ports", craftICMP(remote, 3, 1, quoted(ipprotoICMP, remote, local, 5, 0, ports(0x0800, 0)), 0),
			eventFlagICMP,
			icmpDetail{3, 1, ipprotoICMP, quotedAddrs, remote, local, 0, 0},
		},
		{
			"quote cut before the ports", craftICMP(remote, 3, 3, quoted(unix.IPPROTO_UDP, remote, local, 5, 0, nil), 0),
			eventFlagICMP,
			icmpDetail{3, 3, unix.IPPROTO_UDP, quotedAddrs, remote, local, 0, 0},
		},
		{
			"quote not IPv4: type and code only", craftICMP(remote, 3, 3, append([]byte{0x65}, make([]byte, 27)...), 0),
			eventFlagICMP,
			icmpDetail{Type: 3, Code: 3, QuotedSrc: "0.0.0.0", QuotedDst: "0.0.0.0"},
		},
		{
			"quote with a bad IHL: type and code only", craftICMP(remote, 3, 3, quoted(unix.IPPROTO_UDP, remote, local, 4, 0, ports(1, 2)), 0),
			eventFlagICMP,
			icmpDetail{Type: 3, Code: 3, QuotedSrc: "0.0.0.0", QuotedDst: "0.0.0.0"},
		},
		{
			"error with no quote: type and code only", craftICMP(remote, 3, 3, nil, 0),
			eventFlagICMP,
			icmpDetail{Type: 3, Code: 3, QuotedSrc: "0.0.0.0", QuotedDst: "0.0.0.0"},
		},
		{
			"non-first fragment of the ICMP packet: no detail", craftICMP("93.184.216.34", 8, 0, nil, 0x0004),
			0, zeroQuoted,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ret, _, err := objs.CwTcEgress.Test(tc.packet)
			require.NoError(t, err)
			require.Equal(t, uint32(tcActShot), ret, "the verdict is unchanged")
			evt := readOneEvent(t, rd)
			require.Equal(t, uint8(4), evt.IpVersion)
			require.Equal(t, uint8(ipprotoICMP), evt.IpProto)
			require.Equal(t, uint16(0), evt.SrcPort, "still a protocol block")
			require.Equal(t, uint16(ipprotoICMP), evt.DstPort, "still a protocol block")
			require.Equal(t, tc.wantFlags, evt.Flags)
			require.Equal(t, tc.want, decodeICMPDetail(evt.SrcIp6))
			require.Equal(t, [16]byte{}, evt.DstIp6)
		})
	}

	// ICMP cut before its type byte, or after it: judged as before (dropped,
	// a protocol block), with no detail.
	for _, n := range []int{0, 1} {
		pkt := craftICMP("93.184.216.34", 8, 0, nil, 0)
		pkt = pkt[:14+20+n]
		binary.BigEndian.PutUint16(pkt[14+2:14+4], uint16(20+n))
		ret, _, err := objs.CwTcEgress.Test(pkt)
		require.NoError(t, err)
		require.Equal(t, uint32(tcActShot), ret, "truncated after %d ICMP bytes", n)
		evt := readOneEvent(t, rd)
		require.Equal(t, uint16(ipprotoICMP), evt.DstPort)
		require.Zero(t, evt.Flags, "truncated after %d ICMP bytes: no detail", n)
		require.Equal(t, [16]byte{}, evt.SrcIp6)
	}

	// ICMP to an allowed destination: passed, no event, as before.
	ret, _, err := objs.CwTcEgress.Test(craftICMP("140.82.114.3", 3, 3, udpQuote, 0))
	require.NoError(t, err)
	require.Equal(t, uint32(tcActOK), ret)
	requireNoEvent(t, rd, "an allowed ICMP packet emits nothing")
}

// TestICMPDetailLayout pins struct icmp_detail, which pkg/events decodes by
// byte offset from an event's src_ip6.
func TestICMPDetailLayout(t *testing.T) {
	spec, err := LoadTcBpf()
	require.NoError(t, err)
	typ, err := spec.Types.AnyTypeByName("icmp_detail")
	require.NoError(t, err)
	st, ok := typ.(*btf.Struct)
	require.True(t, ok)
	require.Equal(t, uint32(16), st.Size, "icmp_detail fills src_ip6")
	want := map[string]uint32{
		"type": 0, "code": 1, "quoted_proto": 2, "quoted": 3,
		"quoted_saddr": 4, "quoted_daddr": 8, "quoted_sport": 12, "quoted_dport": 14,
	}
	require.Len(t, st.Members, len(want))
	for _, m := range st.Members {
		off, known := want[m.Name]
		require.True(t, known, "unexpected member %q", m.Name)
		require.Equal(t, off, m.Offset.Bytes(), "offset of %q", m.Name)
	}
}
