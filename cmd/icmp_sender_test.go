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
	"bytes"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"

	"github.com/code-cargo/cargowall/bpf"
	"github.com/code-cargo/cargowall/pkg/network"
	"github.com/code-cargo/cargowall/pkg/podenv"
)

// A kernel that refuses the ping and raw socket hook costs only the ICMP
// sender's name: one Info line saying so, nothing at Warn or above, and
// nothing to detach. The TC objects are never touched.
func TestAttachICMPSenders_Refused(t *testing.T) {
	saved := loadSockObjects
	t.Cleanup(func() { loadSockObjects = saved })
	loadSockObjects = func(*bpf.TcBpfObjects, *slog.Logger, *bpf.SockBpfObjects) error {
		return &ebpf.VerifierError{Cause: errors.New("invalid func unknown#46")}
	}
	savedWatch := watchOnLink
	t.Cleanup(func() { watchOnLink = savedWatch })
	watchOnLink = func(string, func(netip.Prefix) error, func(netip.Prefix) error, *slog.Logger) (*network.OnLinkWatcher, error) {
		return nil, errors.New("no such interface")
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var tc bpf.TcBpfObjects
	senders := attachICMPSenders(&tc, podenv.Shape{}, "eth0", logger)
	senders.Close()

	out := buf.String()
	// Two independent lines: the on-link watch that could not start, at
	// Warn, and the hook's refusal, at Info.
	assert.Equal(t, 2, strings.Count(out, "\n"), out)
	assert.Contains(t, out, `level=WARN msg="Cannot watch the interface's IPv6 on-link routes`)
	assert.Equal(t, 1, strings.Count(out, "level=WARN"), "the hook's refusal is not a warning")
	assert.Contains(t, out, `level=INFO msg="ICMP senders will not be named`)
	assert.Contains(t, out, "so every denied ICMP packet is reported as a block, the kernel's answers to inbound traffic included")
	assert.Contains(t, out, "invalid func unknown#46")
	assert.Equal(t, bpf.TcBpfObjects{}, tc)
}
