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

package events

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
)

// icmpLogAttrs are the log attributes for what an ICMP packet was: its type,
// code and name, and for an error the packet it answers, direction
// explicit. None without detail.
func icmpLogAttrs(d *ICMPDetail) []any {
	if d == nil {
		return nil
	}
	attrs := []any{"icmp_type", d.Type, "icmp_code", d.Code, "icmp", d.Name}
	if d.TriggeredBy != nil {
		attrs = append(attrs, "triggered_by", d.TriggeredBy.String())
	}
	return attrs
}

// icmpOwnersComplete is whether every raw ICMP socket a process of this
// network namespace makes has its owner recorded: the ping and raw socket
// hook is attached, at a point that sees every socket that can send through
// this TC hook. cmd sets it (SetICMPOwnersComplete).
var icmpOwnersComplete atomic.Bool

// SetICMPOwnersComplete says whether every raw ICMP socket that can send
// through this TC hook has its owner recorded. Without it every denied ICMP
// packet is reported, as a protocol block: nothing can tell a process's raw
// ICMP socket from the kernel's.
func SetICMPOwnersComplete(on bool) { icmpOwnersComplete.Store(on) }

// kernelICMPAnswer reports whether a denied ICMP packet is the kernel
// answering a packet that arrived, which is still dropped, as TCP's RST and
// SYN-ACK answers to inbound traffic are, but not reported as the job's
// denial. It is when all of these hold:
//
//   - the event says what it was (d), and its type is a reply or an error;
//   - its socket has the kernel's ICMP socket's shape (an AF_INET raw ICMP
//     socket, BpfEventFlagICMPRawSock), a fact read from the packet in the
//     kernel: a forwarded packet has no socket at TC, and a frame written
//     on an AF_PACKET socket has another family;
//   - that socket has no owner recorded (no pid, no step tag), where every
//     raw ICMP socket a process could send it on would have one
//     (ownersComplete);
//   - the datapath dropped it (enforced). Under an auditing policy it
//     passed, and stays a would-block with its detail: the decision is the
//     owner's "still dropped, not reported as a denial", and reaches no
//     packet that was not dropped.
//
// Anything else is a protocol block as before: a request, an unreadable
// type, any packet without the flag, an owned one. Limits:
//
//   - Reported as blocks: a container's own kernel's answers, which reach
//     this host's TC forwarded, with no socket; and a non-first fragment of
//     the kernel's answer, whose type can't be read.
//   - Taken for the kernel's and dropped unreported: a process's raw ICMP
//     socket made before the hook attached, or whose owner the LRU
//     map_sock_pid evicted with no step tag beside it, an eviction the
//     sender can bring about by opening and connecting sockets; and the
//     host's own answer to a packet whose source address a sender forged
//     (a container has CAP_NET_RAW by default), which carries bytes that
//     sender chose to the forged address. Under enforcement each of these
//     is still dropped; only its report is lost.
func kernelICMPAnswer(d *ICMPDetail, flags uint8, socketless, ownersComplete, enforced bool) bool {
	if d == nil || !enforced || !ownersComplete || !socketless || flags&BpfEventFlagICMPRawSock == 0 {
		return false
	}
	kind := ClassifyICMP(d.Type)
	return kind == ICMPReply || kind == ICMPError
}

// inboundICMPAnswerDestinations is how many destinations the dropped
// answers' log names at Info; past that, Debug only.
const inboundICMPAnswerDestinations = 12

// inboundICMPAnswers logs the dropped answers to inbound traffic.
var inboundICMPAnswers = newInboundICMPLog(inboundICMPAnswerDestinations)

// inboundICMPLog logs the first answer to each of up to max destinations
// at Info, says once at Info when the rest go to Debug, and counts them all.
type inboundICMPLog struct {
	mu        sync.Mutex
	seen      map[string]struct{}
	max       int
	overflown bool
	total     atomic.Uint64
}

func newInboundICMPLog(maxDestinations int) *inboundICMPLog {
	return &inboundICMPLog{seen: make(map[string]struct{}), max: maxDestinations}
}

// InboundICMPAnswersDropped is how many of the kernel's ICMP answers to
// inbound traffic were dropped without a denial this run.
func InboundICMPAnswersDropped() uint64 { return inboundICMPAnswers.total.Load() }

// report logs one dropped answer from src to dst, whose display name
// display resolves only for a line that is written.
func (l *inboundICMPLog) report(src, dst string, display func() string, d *ICMPDetail, logger *slog.Logger) {
	l.total.Add(1)
	level := slog.LevelDebug
	overflow := false
	l.mu.Lock()
	if _, seen := l.seen[dst]; !seen {
		if len(l.seen) < l.max {
			l.seen[dst] = struct{}{}
			level = slog.LevelInfo
		} else if !l.overflown {
			l.overflown = true
			overflow = true
		}
	}
	l.mu.Unlock()

	ctx := context.Background()
	if overflow {
		logger.Info("ICMP replies to inbound traffic: more destinations than are logged at Info; the rest at Debug",
			"logged_destinations", l.max)
	}
	if !logger.Enabled(ctx, level) {
		return
	}
	attrs := append([]any{
		"src", src, "dst", display(), "dst_ip", dst,
		"kind", ClassifyICMP(d.Type).String(),
	}, icmpLogAttrs(d)...)
	attrs = append(attrs, "denial", false)
	logger.Log(ctx, level, "ICMP reply to inbound traffic dropped", attrs...)
}
