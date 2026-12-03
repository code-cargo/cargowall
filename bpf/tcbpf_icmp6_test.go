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
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// craftICMPv6To is an IPv6 packet from fe80::1 to dst carrying an ICMPv6
// message of typ and code (an 8-byte header), then body.
func craftICMPv6To(t *testing.T, dst string, typ, code uint8, body []byte) []byte {
	t.Helper()
	icmp := append([]byte{typ, code, 0, 0, 0, 0, 0, 0}, body...)
	return append(append(craftEthHeader(ethPIPv6), craftIPv6Header(dst, ipprotoICMPv6, len(icmp))...), icmp...)
}

// truncatedICMPv6To is an IPv6 packet to dst whose ICMPv6 header is its
// type byte alone.
func truncatedICMPv6To(t *testing.T, dst string, typ uint8) []byte {
	t.Helper()
	pkt := craftICMPv6To(t, dst, typ, 0, nil)
	pkt = pkt[:14+40+1]
	binary.BigEndian.PutUint16(pkt[14+4:14+6], 1)
	return pkt
}

// craftIPv6FragmentedICMPv6To is craftIPv6FragmentedICMPv6 to dst.
func craftIPv6FragmentedICMPv6To(t *testing.T, dst string, first bool) []byte {
	t.Helper()
	frag := craftIPv6FragmentHdr(ipprotoICMPv6, first)
	icmp := []byte{128, 0, 0, 0, 0, 0, 0, 0}
	pkt := append(craftEthHeader(ethPIPv6), craftIPv6Header(dst, ipprotoFrag, len(frag)+len(icmp))...)
	return append(append(pkt, frag...), icmp...)
}

// quotedV6 is the packet an ICMPv6 error quotes: an IPv6 header with
// next header nh, then l4.
func quotedV6(nh uint8, src, dst string, l4 []byte) []byte {
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(len(l4)))
	h[6] = nh
	h[7] = 64
	copy(h[8:24], net.ParseIP(src).To16())
	copy(h[24:40], net.ParseIP(dst).To16())
	return append(h, l4...)
}

// icmp6Detail is struct icmp6_detail as it rides over an event's src_ip and
// dst_ip.
type icmp6Detail struct {
	Type, Code, Quoted, QuotedNexthdr uint8
	QuotedSport, QuotedDport          uint16
}

func decodeICMP6Detail(evt bpfBlockedEvent) icmp6Detail {
	var b [8]byte
	binary.NativeEndian.PutUint32(b[0:4], evt.SrcIp)
	binary.NativeEndian.PutUint32(b[4:8], evt.DstIp)
	return icmp6Detail{b[0], b[1], b[2], b[3], binary.BigEndian.Uint16(b[4:6]), binary.BigEndian.Uint16(b[6:8])}
}

// putOnLink writes prefix into the on-link map, as the watcher does.
func putOnLink(t *testing.T, objs *TcBpfObjects, prefix string) {
	t.Helper()
	p := netip.MustParsePrefix(prefix)
	require.NoError(t, objs.MapOnlinkV6.Put(TcBpfOnlinkKeyV6{Prefixlen: uint32(p.Bits()), Ip: p.Addr().As16()}, uint8(1)))
}

// ICMPv6 is judged by its destination's rules, as ICMP is on IPv4, except
// what a host needs on its link: to multicast, to link-local, and neighbour
// discovery to an on-link destination. A denied packet's event says what it
// was.
func TestTcEgressICMPv6(t *testing.T) {
	objs := loadBPFObjects(t)
	setupTestRules(t, objs) // deny default; 2606:4700::/32 allowed every protocol
	putOnLink(t, objs, "2001:db8:1::/64")
	// A host allowed TCP 443 only, and one allowed ICMP only (the ICMP key,
	// which ICMPv6 is looked up under).
	tcpOnly := RuleKeyV6(PolicyJob, 128, [16]byte(net.ParseIP("2001:db8:9::443").To16()))
	require.NoError(t, objs.MapCidrsV6.Put(tcpOnly, TcBpfLpmVal{Action: 1, PortSpecific: 1}))
	require.NoError(t, objs.MapPortsV6.Put(RulePortKeyV6(PolicyJob, tcpOnly.Ip, 443, ipprotoTCP, 0), TcBpfPortVal{Action: 1}))
	icmpOnly := RuleKeyV6(PolicyJob, 128, [16]byte(net.ParseIP("2001:db8:9::1").To16()))
	require.NoError(t, objs.MapCidrsV6.Put(icmpOnly, TcBpfLpmVal{Action: 1, PortSpecific: 1}))
	require.NoError(t, objs.MapPortsV6.Put(RulePortKeyV6(PolicyJob, icmpOnly.Ip, 0, ipprotoICMP, 0), TcBpfPortVal{Action: 1}))

	rd, err := ringbuf.NewReader(objs.MapEvents)
	require.NoError(t, err)
	defer rd.Close()

	udpQuote := quotedV6(unix.IPPROTO_UDP, "2001:db8:77::7", "fe80::1", ports(41641, 5353))
	tcpQuote := quotedV6(unix.IPPROTO_TCP, "2001:db8:77::7", "fe80::1", ports(443, 50000))
	hopByHop := func(dst string) []byte {
		ext := craftIPv6ExtHdr(ipprotoICMPv6, 0)
		icmp := []byte{128, 0, 0, 0, 0, 0, 0, 0}
		pkt := append(craftEthHeader(ethPIPv6), craftIPv6Header(dst, ipprotoHopOpts, len(ext)+len(icmp))...)
		return append(append(pkt, ext...), icmp...)
	}
	noDetail := icmp6Detail{}
	for _, tc := range []struct {
		name   string
		packet []byte
		pass   bool
		flags  uint8 // EVENT_FLAG_ICMP when the event carries detail
		want   icmp6Detail
	}{
		{"echo request, no rule", craftICMPv6To(t, "2001:db8::1", 128, 0, nil), false, eventFlagICMP, icmp6Detail{Type: 128}},
		{"echo request, allowed every protocol", craftICMPv6To(t, "2606:4700::1", 128, 0, nil), true, 0, noDetail},
		{"echo request, allowed TCP 443 only", craftICMPv6To(t, "2001:db8:9::443", 128, 0, nil), false, eventFlagICMP, icmp6Detail{Type: 128}},
		{"echo request, allowed ICMP only", craftICMPv6To(t, "2001:db8:9::1", 128, 0, nil), true, 0, noDetail},
		{"echo reply, no rule", craftICMPv6To(t, "2001:db8::1", 129, 0, nil), false, eventFlagICMP, icmp6Detail{Type: 129}},
		{"echo request to link-local", craftICMPv6To(t, "fe80::2", 128, 0, nil), true, 0, noDetail},
		{"echo request to multicast", craftICMPv6To(t, "ff02::1", 128, 0, nil), true, 0, noDetail},
		{"router solicitation to link-local", craftICMPv6To(t, "fe80::1", 133, 0, nil), true, 0, noDetail},
		{"neighbour solicitation on the link", craftICMPv6To(t, "2001:db8:1::5", 135, 0, nil), true, 0, noDetail},
		{"neighbour advertisement on the link", craftICMPv6To(t, "2001:db8:1::5", 136, 0, nil), true, 0, noDetail},
		{"neighbour solicitation off the link", craftICMPv6To(t, "2001:db8:2::5", 135, 0, nil), false, eventFlagICMP, icmp6Detail{Type: 135}},
		{"neighbour advertisement off the link", craftICMPv6To(t, "2001:db8:2::5", 136, 0, nil), false, eventFlagICMP, icmp6Detail{Type: 136}},
		{"echo request to an on-link address", craftICMPv6To(t, "2001:db8:1::5", 128, 0, nil), false, eventFlagICMP, icmp6Detail{Type: 128}},
		{
			"port unreachable quoting UDP", craftICMPv6To(t, "2001:db8::1", 1, 4, udpQuote), false, eventFlagICMP,
			icmp6Detail{1, 4, quotedAll, unix.IPPROTO_UDP, 41641, 5353},
		},
		{
			"packet too big quoting TCP", craftICMPv6To(t, "2001:db8::1", 2, 0, tcpQuote), false, eventFlagICMP,
			icmp6Detail{2, 0, quotedAll, unix.IPPROTO_TCP, 443, 50000},
		},
		{
			"time exceeded quoting UDP", craftICMPv6To(t, "2001:db8::1", 3, 0, udpQuote), false, eventFlagICMP,
			icmp6Detail{3, 0, quotedAll, unix.IPPROTO_UDP, 41641, 5353},
		},
		{
			"parameter problem quoting ICMPv6: no ports", craftICMPv6To(t, "2001:db8::1", 4, 1,
				quotedV6(ipprotoICMPv6, "2001:db8:77::7", "fe80::1", ports(0x8000, 0))), false, eventFlagICMP,
			icmp6Detail{4, 1, quotedAddrs, ipprotoICMPv6, 0, 0},
		},
		{"error with no quote: type and code only", craftICMPv6To(t, "2001:db8::1", 1, 4, nil), false, eventFlagICMP, icmp6Detail{Type: 1, Code: 4}},
		{"echo request behind hop-by-hop", hopByHop("2001:db8::1"), false, eventFlagICMP, icmp6Detail{Type: 128}},
		{"fragmented echo, first", craftIPv6FragmentedICMPv6To(t, "2001:db8::1", true), false, eventFlagICMP, icmp6Detail{Type: 128}},
		{"fragmented echo, non-first: judged, no detail", craftIPv6FragmentedICMPv6To(t, "2001:db8::1", false), false, 0, noDetail},
		{"truncated ICMPv6 header: judged, no detail", truncatedICMPv6To(t, "2001:db8::1", 128), false, 0, noDetail},
		// The code byte missing: the type is not read, so not even
		// neighbour discovery on the link passes.
		{"truncated neighbour solicitation on the link: judged", truncatedICMPv6To(t, "2001:db8:1::5", 135), false, 0, noDetail},
		{"truncated ICMPv6 header to link-local", truncatedICMPv6To(t, "fe80::2", 128), true, 0, noDetail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ret, _, err := objs.CwTcEgress.Test(tc.packet)
			require.NoError(t, err)
			if tc.pass {
				require.Equal(t, uint32(tcActOK), ret)
				requireNoEvent(t, rd, "a packet that passes makes no event")
				return
			}
			require.Equal(t, uint32(tcActShot), ret)
			evt := readOneEvent(t, rd)
			require.Equal(t, uint8(6), evt.IpVersion)
			require.Equal(t, uint8(ipprotoICMPv6), evt.IpProto)
			require.Equal(t, uint16(0), evt.SrcPort, "a protocol block")
			require.Equal(t, uint16(ipprotoICMPv6), evt.DstPort, "a protocol block")
			require.Equal(t, tc.flags, evt.Flags&^eventFlagStepTier)
			require.Equal(t, tc.want, decodeICMP6Detail(evt))
		})
	}

	// Audit mode: the same packet passes, and is reported.
	require.NoError(t, objs.MapAuditMode.Put(uint32(0), uint8(1)))
	ret, _, err := objs.CwTcEgress.Test(craftICMPv6To(t, "2001:db8::1", 128, 0, nil))
	require.NoError(t, err)
	require.Equal(t, uint32(tcActOK), ret)
	require.Equal(t, uint8(128), decodeICMP6Detail(readOneEvent(t, rd)).Type)
}

// The on-link map is the uplink's view: emptied, a unicast neighbour
// solicitation to the neighbour is judged by policy, while to link-local
// and by multicast it still passes.
func TestTcEgressICMPv6OnLinkEmpty(t *testing.T) {
	objs := loadBPFObjects(t)
	setupTestRules(t, objs)
	for _, c := range []struct {
		dst  string
		pass bool
	}{{"2001:db8:1::5", false}, {"fe80::5", true}, {"ff02::1:ff00:5", true}} {
		ret, _, err := objs.CwTcEgress.Test(craftICMPv6To(t, c.dst, 135, 0, nil))
		require.NoError(t, err)
		require.Equal(t, c.pass, ret == tcActOK, c.dst)
	}
}

// TestICMP6DetailLayout pins struct icmp6_detail, which pkg/events decodes
// by byte offset from an event's src_ip and dst_ip.
func TestICMP6DetailLayout(t *testing.T) {
	spec, err := LoadTcBpf()
	require.NoError(t, err)
	typ, err := spec.Types.AnyTypeByName("icmp6_detail")
	require.NoError(t, err)
	st, ok := typ.(*btf.Struct)
	require.True(t, ok)
	require.Equal(t, uint32(8), st.Size, "icmp6_detail fills src_ip and dst_ip")
	want := map[string]uint32{"type": 0, "code": 1, "quoted": 2, "quoted_nexthdr": 3, "quoted_sport": 4, "quoted_dport": 6}
	require.Len(t, st.Members, len(want))
	for _, m := range st.Members {
		require.Equal(t, want[m.Name], m.Offset.Bytes(), "offset of %q", m.Name)
	}
	// And src_ip and dst_ip are contiguous in blocked_event.
	ev, err := spec.Types.AnyTypeByName("blocked_event")
	require.NoError(t, err)
	off := map[string]uint32{}
	for _, m := range ev.(*btf.Struct).Members {
		off[m.Name] = m.Offset.Bytes()
	}
	require.Equal(t, off["src_ip"]+4, off["dst_ip"])
}

// The cgroup hook records the ICMPv6 TC can deny, with ports 0, for TC's
// event to join, as it does ICMP; it records nothing for what always
// passes (to link-local, neighbour discovery on the link). It never denies
// ICMPv6.
func TestOriginRecordsICMPv6(t *testing.T) {
	objs := loadOriginObjects(t)
	p := netip.MustParsePrefix("2001:db8:1::/64")
	require.NoError(t, objs.MapOnlinkV6.Put(OriginBpfOnlinkKeyV6{Prefixlen: uint32(p.Bits()), Ip: p.Addr().As16()}, uint8(1)))
	rd, err := ringbuf.NewReader(objs.MapOriginEvents)
	require.NoError(t, err)
	t.Cleanup(func() { rd.Close() })
	for _, mode := range []uint8{originModeObserve, originModeEnforce} {
		setOriginMode(t, objs, mode)
		for _, c := range []struct {
			name   string
			pkt    []byte
			record bool
		}{
			{"echo request off the link", craftICMPv6To(t, "2001:db8::1", 128, 0, nil), true},
			{"neighbour solicitation off the link", craftICMPv6To(t, "2001:db8:2::5", 135, 0, nil), true},
			{"neighbour solicitation on the link", craftICMPv6To(t, "2001:db8:1::5", 135, 0, nil), false},
			{"echo request to link-local", craftICMPv6To(t, "fe80::2", 128, 0, nil), false},
			// Read as TC reads it: with no code byte the type is unknown,
			// so TC judges it, and the record is here for its event.
			{"truncated neighbour solicitation on the link", truncatedICMPv6To(t, "2001:db8:1::5", 135), true},
		} {
			ret, err := objs.CwCgEgress.Run(&ebpf.RunOptions{Data: c.pkt})
			require.NoError(t, err)
			require.Equal(t, uint32(1), ret, "%s: never denied here", c.name)
			recs := collectOriginRecords(t, rd, 300*time.Millisecond)
			if !c.record {
				require.Empty(t, recs, c.name)
				continue
			}
			require.Len(t, recs, 1, c.name)
			require.Equal(t, uint8(6), recs[0].IpVersion)
			require.Equal(t, uint8(ipprotoICMPv6), recs[0].IpProto)
			require.Zero(t, recs[0].DstPort)
		}
	}
}

// A local destination (here a bridge's subnet) is carved from this hook's
// verdict whatever the protocol, and its record is left out: TC is not on
// the bridge, so nothing would join it. ICMP and ICMPv6 are carved whether
// or not the destination is local, and recorded in both families, since TC
// judges them and its event joins the record.
func TestOriginLocalCarveRecordsICMPOnly(t *testing.T) {
	objs := loadOriginObjects(t)
	setOriginMode(t, objs, originModeEnforce)
	require.NoError(t, objs.MapLocalNets.Put(
		OriginBpfLpmKey{Prefixlen: 24, Ip: ipToU32("10.99.7.0")}, uint8(1)))
	p := netip.MustParsePrefix("fd00:77::/64")
	require.NoError(t, objs.MapLocalNetsV6.Put(
		OriginBpfLpmKeyV6{Prefixlen: uint32(p.Bits()), Ip: p.Addr().As16()}, uint8(1)))
	rd, err := ringbuf.NewReader(objs.MapOriginEvents)
	require.NoError(t, err)
	t.Cleanup(func() { rd.Close() })
	for _, c := range []struct {
		name string
		pkt  []byte
		// recorded is the protocol of the one record expected, 0 for none.
		recorded uint8
	}{
		{"IPv4 TCP", craftIPv4TCP(t, "10.99.7.3", 443), 0},
		{"IPv4 ICMP", craftIPv4ICMP(t, "10.99.7.3"), ipprotoICMP},
		{"IPv6 TCP", craftIPv6TCP(t, "fd00:77::3", 443), 0},
		{"IPv6 ICMPv6", craftICMPv6To(t, "fd00:77::3", 128, 0, nil), ipprotoICMPv6},
	} {
		ret, err := objs.CwCgEgress.Run(&ebpf.RunOptions{Data: c.pkt})
		require.NoError(t, err)
		require.Equal(t, uint32(1), ret, "%s: carved, so never denied here", c.name)
		recs := collectOriginRecords(t, rd, 300*time.Millisecond)
		if c.recorded == 0 {
			require.Empty(t, recs, c.name)
			continue
		}
		require.Len(t, recs, 1, c.name)
		require.Equal(t, c.recorded, recs[0].IpProto, c.name)
		require.Equal(t, uint8(originVerdictNone), recs[0].Verdict, "%s: no verdict from this hook", c.name)
	}
}
