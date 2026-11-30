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

// icmpAnswer reports whether a denied ICMP packet's type makes it an answer:
// a reply or an error, which a host sends in answer to a packet that
// arrived. Without detail it can't be told, and is not.
func icmpAnswer(d *ICMPDetail) bool {
	if d == nil {
		return false
	}
	kind := ClassifyICMP(d.Type)
	return kind == ICMPReply || kind == ICMPError
}

// hasOwner reports whether anything on the event ties its socket to a
// process of the job: a pid, a process name, a step tag, or a container
// from enrichment. A kernel socket has none of them: the kernel's own
// sockets are never step-tagged and never join a container.
func hasOwner(a *AuditEvent) bool {
	return a.PID != 0 || a.Process != "" || a.StepOrdinal != 0 || a.ContainerID != "" || a.ContainerOrigin
}

// An ICMP answer (icmpAnswer) whose socket has no owner (hasOwner) is the
// kernel answering a packet that arrived, not anything the job chose to
// send. It is still dropped, as TCP's RST and SYN-ACK answers to inbound
// traffic are, but it is not reported as the job's denial: no audit record,
// no notification, no late-allow, and no reverse lookup, since it is
// decided before the event is prepared. A request is a denial whoever sent
// it, and so is any ICMP packet a job process sent, a reply or error it
// crafted included, and one whose type couldn't be read.
//
// Where the ping and raw socket hook did not load, no ICMP socket has a pid,
// so a socket's step tag or container is all that tells. And a process's
// answer goes unreported, taken for the kernel's, whenever its socket shows
// no owner at TC: a socket made before the hook attached, an owner evicted
// from the LRU map_sock_pid with no step tag beside it, a frame written on
// an AF_PACKET socket (which passes no inet socket hook), and a packet
// forwarded from a container that enrichment can't name. TCP's answers to
// inbound traffic are judged the same way.

// inboundICMPAnswers logs the dropped answers to inbound traffic: once at
// Info per destination and message per run, then at Debug.
var inboundICMPAnswers = newInboundICMPLog(4096)

// inboundICMPLog remembers which (destination, message) pairs it has
// logged at Info, up to max; past that, every new one goes to Debug.
type inboundICMPLog struct {
	mu   sync.Mutex
	seen map[string]struct{}
	max  int
}

func newInboundICMPLog(maxEntries int) *inboundICMPLog {
	return &inboundICMPLog{seen: make(map[string]struct{}), max: maxEntries}
}

// report logs one dropped answer from src to dst (shown as display), which
// enforced dropped or, in audit mode, would have.
func (l *inboundICMPLog) report(src, dst, display string, enforced bool, d *ICMPDetail, logger *slog.Logger) {
	key := dst + " " + d.Summary()
	l.mu.Lock()
	_, seen := l.seen[key]
	first := !seen && len(l.seen) < l.max
	if first {
		l.seen[key] = struct{}{}
	}
	l.mu.Unlock()

	msg := "ICMP reply to inbound traffic dropped"
	if !enforced {
		msg = "ICMP reply to inbound traffic would be dropped (audit mode)"
	}
	level := slog.LevelDebug
	if first {
		level = slog.LevelInfo
	}
	attrs := append([]any{
		"src", src, "dst", display, "dst_ip", dst,
		"kind", ClassifyICMP(d.Type).String(),
	}, icmpLogAttrs(d)...)
	attrs = append(attrs, "denial", false)
	logger.Log(context.Background(), level, msg, attrs...)
}
