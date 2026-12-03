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

// ICMPAnswers is how the ring-buffer reader treats the kernel's ICMP
// answers to inbound traffic: whether it may tell them from a process's
// (SetOwnersComplete), and the log of those it leaves unreported. Nil treats every
// denied ICMP packet as a protocol block, and so does the zero value until
// SetOwnersComplete. Use it by pointer.
type ICMPAnswers struct {
	ownersComplete atomic.Bool
	log            inboundICMPLog
}

// NewICMPAnswers is an ICMPAnswers that demotes nothing until
// SetOwnersComplete; the zero value is the same.
func NewICMPAnswers() *ICMPAnswers { return &ICMPAnswers{} }

// SetOwnersComplete says whether every raw ICMP socket that can send
// through this TC hook has its owner recorded. Without it every denied ICMP
// packet is reported, as a protocol block: nothing can tell a process's raw
// ICMP socket from the kernel's.
func (a *ICMPAnswers) SetOwnersComplete(on bool) { a.ownersComplete.Store(on) }

// Unreported is how many of the kernel's ICMP answers to inbound traffic
// went unreported as denials: dropped under enforcement, and passed under
// an auditing policy.
func (a *ICMPAnswers) Unreported() (dropped, passed uint64) {
	if a == nil {
		return 0, 0
	}
	return a.log.dropped.Load(), a.log.passed.Load()
}

// kernelAnswer is kernelICMPAnswer with a's switch; false for nil.
func (a *ICMPAnswers) kernelAnswer(d *ICMPDetail, flags uint8, socketless bool) bool {
	return a != nil && kernelICMPAnswer(d, flags, socketless, a.ownersComplete.Load())
}

// report logs one unreported answer; see inboundICMPLog.report.
func (a *ICMPAnswers) report(src, dst string, display func() string, enforced bool, d *ICMPDetail, logger *slog.Logger) {
	a.log.report(src, dst, display, enforced, d, logger)
}

// hasOwner reports whether anything on a prepared, enriched record ties its
// socket to a process: a pid, a process name, a step tag, or a container.
func hasOwner(a *AuditEvent) bool {
	return a.PID != 0 || a.Process != "" || a.StepOrdinal != 0 || a.ContainerID != "" || a.ContainerOrigin
}

// kernelICMPAnswer reports whether a denied ICMP packet is the kernel
// answering a packet that arrived, or its own neighbour discovery, which is
// not reported as the job's denial, as TCP's RST and SYN-ACK answers to inbound traffic are not. The
// datapath treats it as any denial: dropped under enforcement, passed under
// an auditing policy, where it writes no would-block either (the owner's
// decision, 2026-11-30). It is when all of these hold:
//
//   - the event says what it was (d), and its type is a reply or an error:
//     for ICMP, replies 0, 14, 16, 18, 43 and errors 3, 4, 5, 11, 12; for
//     ICMPv6, echo reply 129 and errors 1-4 (d.Kind); or ICMPv6 neighbour
//     discovery (133-137), which reaches here only to a destination off the
//     uplink's link (on it, it passes unjudged): the kernel's unicast probe
//     goes only to a neighbour something already sent to, whose own packet
//     is judged and reported, and its advertisement answers a solicitation
//     that arrived, so neither is the job's;
//   - its socket has the kernel's ICMP socket's shape (a raw ICMP socket
//     of its family, AF_INET or AF_INET6, BpfEventFlagICMPRawSock), a fact
//     read from the packet in the
//     kernel: a forwarded packet has no socket at TC, and a frame written
//     on an AF_PACKET socket has another family;
//   - that socket has no owner recorded (no pid, no step tag), where every
//     raw ICMP socket a process could send it on would have one
//     (ownersComplete); and, checked after container enrichment, which can
//     restore an evicted owner from the flow's origin record, still none
//     (hasOwner).
//
// Anything else is a protocol block as before: a request (ICMP 8, 10, 13,
// 15, 17, 42; ICMPv6 128) or another type, an unreadable type, any packet
// without the flag (a forwarded or AF_PACKET neighbour-discovery packet
// included), an owned one (a process's crafted neighbour discovery
// included). Limits:
//
//   - Reported as blocks: a container's own kernel's answers, which reach
//     this host's TC forwarded, with no socket; and a non-first fragment of
//     the kernel's answer, whose type can't be read.
//   - Taken for the kernel's and left unreported: a process's raw ICMP
//     socket made before the hook attached, or whose owner the LRU
//     map_sock_pid evicted with no step tag beside it, an eviction the
//     sender can bring about by opening and connecting sockets (keeping the
//     owner in socket-local storage, BPF_MAP_TYPE_SK_STORAGE, which lives
//     and dies with the socket, would remove this one); and the
//     host's own answer to a packet whose source address a sender forged
//     (a container has CAP_NET_RAW by default), which carries bytes that
//     sender chose to the forged address; and neighbour discovery a
//     process crafts on such a raw socket. Under enforcement each of these
//     is dropped and unreported; under an auditing policy it leaves the
//     machine and is unreported. The owner accepted that trade for audit
//     mode on 2026-11-30.
func kernelICMPAnswer(d *ICMPDetail, flags uint8, socketless, ownersComplete bool) bool {
	if d == nil || !ownersComplete || !socketless || flags&BpfEventFlagICMPRawSock == 0 {
		return false
	}
	kind := d.Kind()
	return kind == ICMPReply || kind == ICMPError || kind == ICMPNeighbourDiscovery
}

// inboundICMPAnswerDestinations is how many destinations the unreported
// answers' log names at Info; past that, Debug only.
const inboundICMPAnswerDestinations = 12

// inboundICMPLog logs the first answer to each of up to
// inboundICMPAnswerDestinations destinations at Info, says once at Info
// when the rest go to Debug, and counts them all. Its zero value is ready.
type inboundICMPLog struct {
	mu        sync.Mutex
	seen      map[string]struct{}
	overflown bool
	dropped   atomic.Uint64 // under enforcement
	passed    atomic.Uint64 // under an auditing policy
}

// report logs one unreported answer from src to dst, which enforced
// dropped and an auditing policy passed, and whose display name display
// resolves only for a line that is written.
func (l *inboundICMPLog) report(src, dst string, display func() string, enforced bool, d *ICMPDetail, logger *slog.Logger) {
	what := "ICMP reply to inbound traffic"
	if d.Kind() == ICMPNeighbourDiscovery {
		what = "ICMPv6 neighbour discovery to a destination off the link"
	}
	msg := what + " dropped"
	if enforced {
		l.dropped.Add(1)
	} else {
		l.passed.Add(1)
		msg = what + " passed (audit mode)"
	}
	level := slog.LevelDebug
	overflow := false
	l.mu.Lock()
	if l.seen == nil {
		l.seen = make(map[string]struct{})
	}
	if _, seen := l.seen[dst]; !seen {
		if len(l.seen) < inboundICMPAnswerDestinations {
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
			"logged_destinations", inboundICMPAnswerDestinations)
	}
	if !logger.Enabled(ctx, level) {
		return
	}
	attrs := append([]any{
		"src", src, "dst", display(), "dst_ip", dst,
		"kind", d.Kind().String(),
	}, icmpLogAttrs(d)...)
	attrs = append(attrs, "denial", false)
	logger.Log(ctx, level, msg, attrs...)
}
