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
	"errors"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// queryFrom sends payload to addr from local port sport, marked as the
// proxy's own when marked, and returns the socket. Once it is closed the
// next sender can take the port, while the flow's conntrack entry is still
// live.
func queryFrom(t *testing.T, sport int, addr, payload string, marked bool) *net.UDPConn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.UDPAddr{Port: sport}}
	if marked {
		d.Control = MarkDNSProxySocket
	}
	c, err := d.Dial(ipNet("udp", addr), addr)
	require.NoError(t, err)
	_, err = c.Write([]byte(payload))
	require.NoError(t, err)
	return c.(*net.UDPConn)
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
	require.NoError(t, r.OwnZoneRefused())

	// left reports whether a packet carrying payload left by cw0 within
	// wait: what the kernel routes out of a TUN is what a read of it returns.
	left := func(payload string, wait time.Duration) bool {
		buf := make([]byte, 2048)
		for end := time.Now().Add(wait); time.Now().Before(end); {
			require.NoError(t, wire.SetReadDeadline(end))
			n, err := wire.Read(buf)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return false
			}
			require.NoError(t, err)
			if bytes.Contains(buf[:n], []byte(payload)) {
				return true
			}
		}
		return false
	}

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
		require.True(t, left("own-second", arrives),
			"%s: the proxy's own query, from a port a redirected query just used, must leave for its resolver", c.resolver)
		got, _ = received(t, c.proxy, absent)
		require.Empty(t, got, "%s: the proxy's own query came back to the proxy", c.resolver)
		got, _ = resentUntil(t, wire, c.answer(uint16(port)), own, "answer", arrives)
		require.Equal(t, "answer", got, "%s: the resolver's answer must reach the proxy's own query", c.resolver)
		own.Close()

		// The proxy's own query's port, then a query to redirect from it.
		queryFrom(t, port+1, c.resolver, "own-first", true).Close()
		require.True(t, left("own-first", arrives), "%s: the proxy's own query must leave for its resolver", c.resolver)
		queryFrom(t, port+1, c.resolver, "job-second", false).Close()
		got, _ = received(t, c.proxy, arrives)
		require.Equal(t, "job-second", got,
			"%s: a query from a port the proxy's own query just used must reach the proxy", c.resolver)
		require.False(t, left("job-second", absent), "%s: the query left for the resolver it named", c.resolver)
	}

	conn, err := dialCt()
	require.NoError(t, err)
	defer conn.Close()
	dns := func() (own, others int) {
		tuples, err := dumpTuples(conn, unix.AF_UNSPEC, ctTuple.isDNS)
		require.NoError(t, err)
		for _, ct := range tuples {
			require.Zero(t, ct.zone, "no flow is in a zone in both directions: its replies would never find it")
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
	own, others := dns()
	require.Equal(t, 4, own, "each of the proxy's own queries must have a flow of its own, in its zone")
	require.Equal(t, 4, others, "each redirected query must have a flow of its own, in no zone")
	require.NoError(t, FlushDNSConntrack(discardLogger(), true))
	own, others = dns()
	require.Zero(t, own+others, "the flush must delete DNS flows in the proxy's zone as well as the rest")
}

// TestDNSRedirect_OwnZoneRefused: a kernel built without conntrack zones,
// which a ct key no kernel has stands in for, gets the same redirect without
// the proxy's own queries' zone. OwnZoneRefused says why, a warning says
// what it costs, and the zone is not asked for again.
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

	require.ErrorIs(t, r.OwnZoneRefused(), unix.EOPNOTSUPP)
	require.Nil(t, r.IPv6Refused(), "the zone's refusal must not be taken for the family's")
	require.Equal(t, owns, r.owned, "the zone's refusal must not be taken for the owner flag's")
	require.Equal(t, map[string]int{"inet output": 10, "inet input": 2}, redirectRules(t))
	require.Contains(t, logged.String(), "level=WARN")
	require.Contains(t, logged.String(), "CONFIG_NF_CONNTRACK_ZONES")
	require.Contains(t, logged.String(), "own_queries_zone=false")

	query(t, "10.53.0.2:53", "redirected", false)
	got, _ := received(t, proxy, arrives)
	require.Equal(t, "redirected", got, "without the zone the redirect still redirects")
	query(t, "10.53.0.2:53", "marked", true)
	got, _ = received(t, proxy, absent)
	require.Empty(t, got, "without the zone the proxy's own query still leaves")
}
