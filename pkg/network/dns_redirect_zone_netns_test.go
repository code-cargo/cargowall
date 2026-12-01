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

package network

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net"
	"slices"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// dnsFlows counts the DNS flows conntrack holds: those in the proxy's zone,
// in the original direction, and those in none. A DNS flow in any other
// zone, or in one that holds both its directions, fails the test: the
// redirect sets neither, and a flow held in both would be hidden from its
// own replies.
func dnsFlows(t *testing.T) (own, others int) {
	t.Helper()
	conn, err := dialCt()
	require.NoError(t, err)
	defer conn.Close()
	tuples, err := dumpTuples(conn, unix.AF_UNSPEC, ctTuple.isDNS)
	require.NoError(t, err)
	for _, ct := range tuples {
		require.Zero(t, ct.zone, "a DNS flow in a zone in both directions: %+v", ct)
		switch ct.origZone {
		case DNSProxyCtZone:
			own++
		case 0:
			others++
		default:
			require.Fail(t, "a DNS flow in a zone the redirect never set", "%+v", ct)
		}
	}
	return own, others
}

// TestDNSRedirect_OwnQueriesApart: the proxy's own queries and the DNS the
// redirect sends to it never take each other's conntrack entries. A marked
// query sent from the address and port a redirected query has just used
// still leaves for the resolver it names, and a query sent from the address
// and port a marked one has just used still reaches the proxy, in both
// families, though a conntrack entry lives for seconds after its last
// packet and is found by addresses and ports alone. The resolver's answer
// to such a marked query still reaches it. The marked flows are in the
// proxy's zone, in the original direction, and the flush deletes them as it
// does any DNS flow.
func TestDNSRedirect_OwnQueriesApart(t *testing.T) {
	enterNetns(t)
	wire := addTun(t, "cw0", net.IPv4(10, 53, 0, 1))
	addAddr6(t, "cw0", net.ParseIP("fd53::1"))
	proxy := listenUDP(t, "127.0.0.1:53")
	proxy6 := listenUDP(t, "[::1]:53")
	r := NewDNSRedirect(discardLogger())
	require.NoError(t, r.Install(RedirectSpec{IPv6: true}))
	t.Cleanup(func() { _ = r.Teardown() })
	require.NoError(t, r.zoneRefused)
	require.Equal(t, 2, redirectRules(t)["inet rawoutput"])
	require.Empty(t, tableRules(t, probeTable), "asking the kernel about the zone must leave nothing in place")

	for i, c := range []struct {
		resolver string
		proxy    *net.UDPConn
		answer   func(port uint16) []byte // the resolver's answer to a query from port
	}{
		{"10.53.0.2:53", proxy, func(port uint16) []byte {
			return udp4(net.IPv4(10, 53, 0, 2), net.IPv4(10, 53, 0, 1), 53, port, "answer")
		}},
		{"[fd53::2]:53", proxy6, func(port uint16) []byte {
			return udp6(net.ParseIP("fd53::2"), net.ParseIP("fd53::1"), 53, port, "answer")
		}},
	} {
		port := 41000 + 10*i

		// A redirected query's port, then the proxy's own query from it.
		queryFrom(t, port, c.resolver, "job-first", false).Close()
		got, _ := received(t, c.proxy, arrives)
		require.Equal(t, "job-first", got, "%s: the query must reach the proxy", c.resolver)
		own := queryFrom(t, port, c.resolver, "own-second", true)
		require.True(t, leftBy(t, wire, "own-second", arrives),
			"%s: the proxy's own query, from a port a redirected query just used, must leave for its resolver", c.resolver)
		got, _ = received(t, c.proxy, absent)
		require.Empty(t, got, "%s: the proxy's own query came back to the proxy", c.resolver)
		got, _ = resentUntil(t, wire, c.answer(uint16(port)), own, "answer", arrives)
		require.Equal(t, "answer", got, "%s: the resolver's answer must reach the proxy's own query", c.resolver)
		own.Close()

		// The proxy's own query's port, then a query to redirect from it.
		queryFrom(t, port+1, c.resolver, "own-first", true).Close()
		require.True(t, leftBy(t, wire, "own-first", arrives), "%s: the proxy's own query must leave for its resolver",
			c.resolver)
		queryFrom(t, port+1, c.resolver, "job-second", false).Close()
		got, _ = received(t, c.proxy, arrives)
		require.Equal(t, "job-second", got,
			"%s: a query from a port the proxy's own query just used must reach the proxy", c.resolver)
		require.False(t, leftBy(t, wire, "job-second", absent), "%s: the query left for the resolver it named", c.resolver)
	}

	own, others := dnsFlows(t)
	require.Equal(t, 4, own, "each of the proxy's own queries must have a flow of its own, in its zone")
	require.Equal(t, 4, others, "each redirected query must have a flow of its own, in no zone")
	require.NoError(t, FlushDNSConntrack(discardLogger(), true))
	own, others = dnsFlows(t)
	require.Zero(t, own+others, "the flush must delete DNS flows in the proxy's zone as well as the rest")
}

// TestDNSRedirect_OwnQueriesTCP: the proxy's own DNS over TCP works through
// its zone. The SYN of a marked connection leaves for the resolver; the
// resolver's SYN-ACK, a sport-53 packet off the wire of the kind the input
// guard drops when it opens a flow, finds the flow by its reply tuple and
// completes the handshake; and the handshake's ACK, a later segment of the
// same socket, follows it out. The flow is in the proxy's zone throughout.
func TestDNSRedirect_OwnQueriesTCP(t *testing.T) {
	enterNetns(t)
	local, remote := net.IPv4(10, 53, 0, 1), net.IPv4(10, 53, 0, 2)
	wire := addTun(t, "cw0", local)
	r := NewDNSRedirect(discardLogger())
	require.NoError(t, r.Install(RedirectSpec{}))
	t.Cleanup(func() { _ = r.Teardown() })
	require.NoError(t, r.zoneRefused)

	// A non-blocking connect on a raw descriptor: the test's goroutine must
	// stay on its thread, in its namespace, so the dial cannot wait on
	// another one for a SYN-ACK only this one can send.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(fd)
	require.NoError(t, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, DNSProxyFWMark))
	require.ErrorIs(t, unix.Connect(fd, &unix.SockaddrInet4{Port: 53, Addr: [4]byte(remote.To4())}), unix.EINPROGRESS)

	syn := tcp4Left(t, wire, 53, tcpSYN, arrives)
	require.NotNil(t, syn, "the proxy's own TCP connection must leave for its resolver")
	sport, seq := binary.BigEndian.Uint16(syn), binary.BigEndian.Uint32(syn[4:])
	_, err = wire.Write(tcp4Segment(remote, local, 53, sport, 7000, seq+1, tcpSYN|tcpACK))
	require.NoError(t, err)

	ack := tcp4Left(t, wire, 53, tcpACK, arrives)
	require.NotNil(t, ack, "the resolver's SYN-ACK must reach the proxy's own connection, which then acknowledges it")
	require.EqualValues(t, 7001, binary.BigEndian.Uint32(ack[8:]))
	ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}, int(arrives.Milliseconds()))
	require.NoError(t, err)
	require.Equal(t, 1, ready, "the connection never completed")
	soerr, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
	require.NoError(t, err)
	require.Zero(t, soerr, "the connection failed")

	own, others := dnsFlows(t)
	require.Equal(t, 1, own, "the connection's flow must be in the proxy's zone")
	require.Zero(t, others, "the connection's later segments must not open a flow outside the zone")
}

// TestDNSRedirect_OwnQueriesUntracked: DNS the host has left untracked stays
// untracked, wherever ahead of conntrack its notrack runs: at raw, or as
// here between raw and conntrack. Setting a zone tracks a packet, even one a
// notrack ahead of it exempted, and a notrack does nothing to a packet that
// already has a zone, so the zone rules run last and pass those over: the
// proxy's own query still leaves for its resolver, and conntrack holds no
// flow for it.
func TestDNSRedirect_OwnQueriesUntracked(t *testing.T) {
	enterNetns(t)
	wire := addTun(t, "cw0", net.IPv4(10, 53, 0, 1))

	// The host's own table: nothing this namespace sends is tracked.
	host, err := nftables.New()
	require.NoError(t, err)
	table := host.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "host"})
	raw := host.AddChain(&nftables.Chain{
		Name: "raw", Table: table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityRef(-250),
	})
	host.AddRule(&nftables.Rule{Table: table, Chain: raw, Exprs: []expr.Any{&expr.Notrack{}}})
	require.NoError(t, host.Flush())

	r := NewDNSRedirect(discardLogger())
	require.NoError(t, r.Install(RedirectSpec{}))
	t.Cleanup(func() { _ = r.Teardown() })
	require.NoError(t, r.zoneRefused)

	query(t, "10.53.0.2:53", "untracked", true)
	require.True(t, leftBy(t, wire, "untracked", arrives), "the proxy's own query must leave for its resolver")
	own, others := dnsFlows(t)
	require.Zero(t, own+others, "a query the host left untracked must stay untracked")
}

// TestDNSRedirect_OwnZoneRefused: a kernel built without conntrack zones,
// which a ct key no kernel has stands in for, gets the same redirect without
// the proxy's own queries' zone, and a warning that says what it costs. The
// refusal is the zone's alone: the family and the owner flag are as the
// kernel takes them.
func TestDNSRedirect_OwnZoneRefused(t *testing.T) {
	enterNetns(t)
	addTun(t, "cw0", net.IPv4(10, 53, 0, 1))
	addAddr6(t, "cw0", net.ParseIP("fd53::1"))
	proxy := listenUDP(t, "127.0.0.1:53")
	owns := ownsTables(t)
	var logged bytes.Buffer
	r := NewDNSRedirect(slog.New(slog.NewTextHandler(&logged, nil)))
	r.zoneKey = 0xff
	require.NoError(t, r.Install(RedirectSpec{IPv6: true}), "a refused zone must not cost the redirect")
	t.Cleanup(func() { _ = r.Teardown() })

	require.ErrorIs(t, r.zoneRefused, unix.EOPNOTSUPP)
	require.Nil(t, r.IPv6Refused(), "the zone's refusal must not be taken for the family's")
	require.Equal(t, owns, r.owned, "the zone's refusal must not be taken for the owner flag's")
	require.Equal(t, map[string]int{"inet output": 10, "inet input": 2}, redirectRules(t))
	require.Empty(t, tableRules(t, probeTable), "asking the kernel about the zone must leave nothing in place")
	require.Contains(t, logged.String(), "level=WARN")
	require.Contains(t, logged.String(), "built without CONFIG_NF_CONNTRACK_ZONES")
	require.Contains(t, logged.String(), "own_queries_zone=false")

	query(t, "10.53.0.2:53", "redirected", false)
	got, _ := received(t, proxy, arrives)
	require.Equal(t, "redirected", got, "without the zone the redirect still redirects")
	query(t, "10.53.0.2:53", "marked", true)
	got, _ = received(t, proxy, absent)
	require.Empty(t, got, "without the zone the proxy's own query still leaves")
}

// tablesNamed is the families that hold a table called name, sorted.
func tablesNamed(t *testing.T, name string) []string {
	t.Helper()
	conn, err := nftables.New()
	require.NoError(t, err)
	tables, err := conn.ListTables()
	require.NoError(t, err)
	var fams []string
	for _, table := range tables {
		if table.Name == name {
			fams = append(fams, tableFamily(table.Family).String())
		}
	}
	slices.Sort(fams)
	return fams
}

// addForeignTable makes a table called name in family fam that no socket
// owns, with a chain no hook runs and one rule in it: another program's.
func addForeignTable(t *testing.T, fam nftables.TableFamily, name string) {
	t.Helper()
	conn, err := nftables.New()
	require.NoError(t, err)
	table := conn.AddTable(&nftables.Table{Family: fam, Name: name})
	chain := conn.AddChain(&nftables.Chain{Name: "theirs", Table: table})
	conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictReturn}}})
	require.NoError(t, conn.Flush())
}

// TestDNSRedirect_ProbeNameTaken: a table already standing under the name
// the zone question is put through is not the redirect's to touch, and its
// standing there is not the kernel's answer. With one no socket owns, a
// chain and a rule in it, in each family an install uses, the install
// leaves it as it was, puts the question under this process's own name,
// which leaves nothing, and the redirect has its zone.
func TestDNSRedirect_ProbeNameTaken(t *testing.T) {
	enterNetns(t)
	addForeignTable(t, nftables.TableFamilyINet, probeTable)
	addForeignTable(t, nftables.TableFamilyIPv4, probeTable)
	theirs := map[string]int{"inet theirs": 1, "ip theirs": 1}
	require.Equal(t, theirs, tableRules(t, probeTable))

	for _, ipv6 := range []bool{true, false} {
		fam := "ip"
		if ipv6 {
			fam = "inet"
		}
		r := NewDNSRedirect(discardLogger())
		require.NoError(t, r.Install(RedirectSpec{IPv6: ipv6}), "%s: a taken name must not cost the redirect", fam)
		require.NoError(t, r.zoneRefused, "%s: a taken name must not be taken for a kernel without zones", fam)
		require.Equal(t, 2, redirectRules(t)[fam+" rawoutput"], "%s: the zone's chain", fam)
		require.Equal(t, theirs, tableRules(t, probeTable), "%s: the table already there must stand as it was", fam)
		require.Equal(t, []string{"inet", "ip"}, tablesNamed(t, probeTable))
		require.Empty(t, tablesNamed(t, probeTableOwn()), "%s: asking under the other name must leave nothing in place", fam)
		require.NoError(t, r.Teardown())
	}
}

// TestDNSRedirect_ProbeNameOwned: a table another socket owns under that
// name, which the kernel refuses this one with EPERM and not EEXIST, is
// passed over the same way.
func TestDNSRedirect_ProbeNameOwned(t *testing.T) {
	enterNetns(t)
	requireOwnedTables(t)
	holder, err := installTable(familyInet, probeTable, nftTableFOwner, nil)
	require.NoError(t, err)
	defer holder.Close()

	r := NewDNSRedirect(discardLogger())
	require.NoError(t, r.Install(RedirectSpec{IPv6: true}), "a taken name must not cost the redirect")
	t.Cleanup(func() { _ = r.Teardown() })
	require.NoError(t, r.zoneRefused, "a taken name must not be taken for a kernel without zones")
	require.Equal(t, 2, redirectRules(t)["inet rawoutput"])
	require.Equal(t, []string{"inet"}, tablesNamed(t, probeTable), "the other socket's table must stand")
	require.Empty(t, tablesNamed(t, probeTableOwn()), "asking under the other name must leave nothing in place")
}

// TestDNSRedirect_ProbeNamesTaken: with both names taken the kernel cannot
// be asked, which is neither its refusing the zone nor its refusing the
// family. The install fails and says which tables are in the way, no
// redirect goes in without the zone or for IPv4 alone, and both tables
// stand as they were.
func TestDNSRedirect_ProbeNamesTaken(t *testing.T) {
	enterNetns(t)
	names := []string{probeTable, probeTableOwn()}
	for _, name := range names {
		addForeignTable(t, nftables.TableFamilyINet, name)
	}
	r := NewDNSRedirect(discardLogger())
	err := r.Install(RedirectSpec{IPv6: true})
	t.Cleanup(func() { _ = r.Teardown() })
	require.ErrorIs(t, err, unix.EEXIST)
	require.ErrorIs(t, err, errProbeTable)
	for _, name := range names {
		require.ErrorContains(t, err, " "+name+" ")
		require.Equal(t, map[string]int{"inet theirs": 1}, tableRules(t, name), "%s must stand as it was", name)
	}
	require.Nil(t, r.IPv6Refused(), "a taken name must not be taken for a kernel without inet tables")
	require.Empty(t, tablesNamed(t, RedirectTable), "no redirect may go in where the kernel could not be asked")
}
