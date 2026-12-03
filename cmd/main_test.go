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
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/code-cargo/cargowall/pkg/events"
)

// TestMain keeps the package's reverse lookups off the network. A test that
// runs the event reader on real packets (the ICMP ones do) has each denied
// destination looked up by PTR, through the system resolver unless told
// otherwise, and those destinations are scratch addresses. The result then
// depended on the machine's resolver, and on a runner behind cargowall the
// job's own firewall refused and reported each lookup of an address that is
// not a private one, as 2001:db8::/32 is not. pkg/events' TestMain does the
// same for its tests.
func TestMain(m *testing.M) {
	events.SetReverseDNSResolver(&net.Resolver{PreferGo: true, Dial: noSuchNameDial})
	os.Exit(m.Run())
}

// noSuchNameDial is a resolver's Dial that reaches no server. The
// connection it returns is one end of a pipe whose other end answers every
// query as a name that does not exist: a settled answer, so the lookup is
// not retried. A pipe is the same in whatever network namespace the lookup's
// thread is in.
func noSuchNameDial(context.Context, string, string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		for {
			// A query on a stream: a two-byte length, then the message.
			var size [2]byte
			if _, err := io.ReadFull(server, size[:]); err != nil {
				return
			}
			query := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(server, query); err != nil {
				return
			}
			var q dns.Msg
			if q.Unpack(query) != nil {
				return
			}
			answer, err := new(dns.Msg).SetRcode(&q, dns.RcodeNameError).Pack()
			if err != nil {
				return
			}
			framed := append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...)
			if _, err := server.Write(framed); err != nil {
				return
			}
		}
	}()
	return client, nil
}

// The package's resolver answers a reverse lookup as no such name, which
// the event path takes as final, and needs no server to do it.
func TestNoSuchNameDial(t *testing.T) {
	r := &net.Resolver{PreferGo: true, Dial: noSuchNameDial}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	names, err := r.LookupAddr(ctx, "2001:db8:98::2")
	assert.Empty(t, names)
	var dnsErr *net.DNSError
	require.ErrorAs(t, err, &dnsErr)
	assert.True(t, dnsErr.IsNotFound, "want no such name, got %v", err)
}
