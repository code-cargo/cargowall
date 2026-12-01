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

//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// The allow/deny decision, its rule/config maps, and their key/value structs
// are shared with cw_cg_egress (bpf/originbpf.c) so the enforcing hook
// and its backstop can never diverge. See bpf/verdict.h.
#include "verdict.h"

// map_sock_pid, map_task_nspid and sock_owner_pid, shared with sockbpf.c.
#include "sock_owner.h"

// TC action return codes
#define TC_ACT_UNSPEC (-1)
#define TC_ACT_OK 0
#define TC_ACT_SHOT 2

// Ethernet protocols
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_8021Q 0x8100   // 802.1Q VLAN tag
#define ETH_P_8021AD 0x88A8  // 802.1ad QinQ (double VLAN)

// IP protocol numbers
#define IPPROTO_ICMP 1
#define IPPROTO_IGMP 2
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_HOPOPTS 0    // IPv6 Hop-by-Hop Options
#define IPPROTO_ROUTING 43   // IPv6 Routing Header
#define IPPROTO_FRAGMENT 44  // IPv6 Fragment Header
#define IPPROTO_GRE 47
#define IPPROTO_ESP 50
#define IPPROTO_AH 51
#define IPPROTO_ICMPV6 58
#define IPPROTO_DSTOPTS 60   // IPv6 Destination Options
#define IPPROTO_MH 135       // IPv6 Mobility Header
#define IPPROTO_SCTP 132

// IPv6 header is always 40 bytes (no variable-length options like IPv4 IHL)
#define IPV6_HDR_LEN 40

// TCP flags (byte 13 of TCP header) - explicit masks for portability
#define TCP_FLAG_FIN 0x01
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_RST 0x04
#define TCP_FLAG_PSH 0x08
#define TCP_FLAG_ACK 0x10
#define TCP_FLAG_URG 0x20

// The rule/config structs (rule_key, lpm_val, rule_port_key, port_val, and
// the v6 variants) live in verdict.h, shared with cw_cg_egress.

// ---- Event struct with version discriminator ----

// Event flags (blocked_event.flags bit field)
#define EVENT_FLAG_MIDSTREAM 0x1  // non-SYN TCP drop: established connection killed mid-stream
#define EVENT_FLAG_STEP_TIER 0x2  // the job's rules decided nothing, and the socket's step's own were asked
#define EVENT_FLAG_ICMP          0x4 // ICMP block: struct icmp_detail in src_ip6 (IPv4), icmp6_detail in src_ip and dst_ip (IPv6)
#define EVENT_FLAG_ICMP_RAW_SOCK 0x8 // the packet's socket is a raw ICMP socket of its family, the kernel's own ICMP socket's shape

// icmp_detail.quoted bits: which of the quoted packet's fields were read.
#define ICMP_QUOTED       0x1 // its protocol and addresses
#define ICMP_QUOTED_PORTS 0x2 // its TCP or UDP ports

#define CW_AF_INET 2
#define CW_AF_INET6 10

// ICMP error types, the ones that quote the packet they answer (RFC 792):
// destination unreachable, source quench, redirect, time exceeded,
// parameter problem.
#define ICMP_DEST_UNREACH  3
#define ICMP_SOURCE_QUENCH 4
#define ICMP_REDIRECT      5
#define ICMP_TIME_EXCEEDED 11
#define ICMP_PARAMETERPROB 12

struct blocked_event {
    __u8 ip_version;   // 4 or 6
    __u8 allowed;      // 0 = blocked, 1 = allowed
    __u8 ip_proto;     // L4 protocol (IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP, …)
    __u8 flags;        // EVENT_FLAG_* bits (was padding; wire layout unchanged)
    __u32 src_ip;      // IPv4 (used when ip_version == 4)
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8 src_ip6[16];  // IPv6 (used when ip_version == 6)
    __u8 dst_ip6[16];
    __u64 timestamp;
    __u32 pid;         // process ID (looked up via /proc in userspace)
    __u32 step_ordinal; // workflow step ordinal from map_sock_step (0 = untagged);
                        // occupies the former pad word, keeping the 64-byte layout
} __attribute__((packed));

// BTF anchor: blocked_event is only ever a function-local cast, which clang
// drops from BTF. The unused global keeps it visible so userspace tests can
// verify the layout against the Go mirror (TestBlockedEventLayoutMatchesBTF).
const struct blocked_event *btf_anchor_blocked_event __attribute__((unused));

// What a denied ICMPv4 packet was. An IPv4 event leaves src_ip6 unused, so
// the detail rides there, present when EVENT_FLAG_ICMP says: the flag, not
// the bytes, tells an echo reply (type 0, code 0) from no detail, and
// quoted says which of the quoted packet's fields were read. The quoted
// packet is the one an ICMP error answers, copied from inside it as it was:
// on this host's egress, a packet the host received, so its source is the
// remote side and its destination this host. Addresses and ports stay in
// network byte order.
struct icmp_detail {
    __u8 type;
    __u8 code;
    __u8 quoted_proto;
    __u8 quoted;        // ICMP_QUOTED* bits
    __u32 quoted_saddr;
    __u32 quoted_daddr;
    __u16 quoted_sport;
    __u16 quoted_dport;
} __attribute__((packed));

_Static_assert(sizeof(struct icmp_detail) <= 16, "icmp_detail must fit in blocked_event.src_ip6");

const struct icmp_detail *btf_anchor_icmp_detail __attribute__((unused));

// What a denied ICMPv6 packet was. An IPv6 event leaves src_ip and dst_ip
// unused, eight contiguous bytes, so the detail rides there, present when
// EVENT_FLAG_ICMP says. For an error (types 1-4) it carries the quoted
// packet's next header and, when that is TCP or UDP directly after the
// quoted IPv6 header, its ports, in network byte order; the quoted
// addresses don't fit, and the event's own addresses are usually theirs
// reversed.
struct icmp6_detail {
    __u8 type;
    __u8 code;
    __u8 quoted;          // ICMP_QUOTED* bits: ICMP_QUOTED for the next header
    __u8 quoted_nexthdr;
    __u16 quoted_sport;
    __u16 quoted_dport;
} __attribute__((packed));

_Static_assert(sizeof(struct icmp6_detail) == 8, "icmp6_detail must fill blocked_event.src_ip and dst_ip");

const struct icmp6_detail *btf_anchor_icmp6_detail __attribute__((unused));


// The rule/config maps (map_default_action, map_cidrs, map_ports,
// map_cidrs_v6, map_ports_v6, map_audit_mode) now live in verdict.h, shared
// with cw_cg_egress. map_events and map_sock_pid below stay owned here:
// cw_tc_egress emission is TC-specific and unchanged.

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} map_events SEC(".maps");

// map_sock_pid (socket cookie → PID) lives in sock_owner.h, shared with
// the ICMP-sender hook in sockbpf.c.

// Rate-limit maps for mid-stream drop events: a killed TCP connection
// retransmits for minutes (and in audit mode non-SYN data segments flow
// continuously), so emit at most one event per (dst_ip, dst_port, proto,
// step tier asked) per interval. 10s caps each at 6 events/min, so up to
// 12 per destination tuple, one series for each tier, while refreshing
// well inside the 5-minute RecentBlocks TTL, so the late-allow reconciler
// always has a live entry. 4096 entries: up to two per distinct blocked
// destination tuple, one per tier, ~110KB worst case. LRU eviction under
// pressure costs an occasional duplicate event, never a lost verdict.
#define MIDSTREAM_EMIT_INTERVAL_NS (10ULL * 1000000000ULL)

// One exact destination tuple: the rate-limit key, policy-free since it
// keys what was blocked, not the rule that blocked it. Whether the step
// tier was asked keys it too, so a denial whose tier changes (a step
// identified mid-flow, or a job rule installed for the destination) is
// reported at once, not swallowed by the earlier event's interval. Each
// tier is limited on its own: sockets of both kinds to one destination,
// whose data flows on under audit, cannot make the events alternate per
// packet, and a return to a tier already reported for the destination
// within the interval stays limited: some socket's event has reported
// that tier for the destination in the interval, though not necessarily
// this socket's step.
struct port_key {
    __u32 ip;
    __u16 port;
    __u8 proto;
    __u8 step_tier;  // EVENT_FLAG_STEP_TIER of the event, or 0
} __attribute__((packed));

struct port_key_v6 {
    __u8 ip[16];
    __u16 port;
    __u8 proto;
    __u8 step_tier;  // as in port_key
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct port_key);
    __type(value, __u64);   // last emit, bpf_ktime_get_ns()
    __uint(max_entries, 4096);
} map_midstream_seen SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct port_key_v6);
    __type(value, __u64);   // last emit, bpf_ktime_get_ns()
    __uint(max_entries, 4096);
} map_midstream_seen_v6 SEC(".maps");

// ---- Step attribution (per-workflow-step audit) ----
//
// Runner.Worker forks one direct child process per workflow step. The
// cw_step_fork tracepoint (stepbpf.c, loaded separately because it needs kernel
// BTF) tags each such child with a monotonically increasing step ordinal;
// every other fork inherits the forking thread's tag, so a step's entire
// process subtree — including daemonized survivors — carries its ordinal.
// The cgroup hooks copy the tag onto each socket cookie at creation, and
// again at connect and some sends (see step_tag_socket), and TC embeds it
// in events. The verdict reads a socket's tag only to find its step's own
// allow rules (map_sock_step and map_step_policy, in verdict.h); the
// kernel otherwise only ever increments and copies.

// Reserved ordinal values. Documentation of the map value space only — no
// BPF program compares against them; they are written and interpreted by
// userspace (pkg/steps seeds them, pkg/events mirrors them as StepOrdinal*),
// and steps.Start bounds --step-ordinal-base away from them.
#define STEP_ORD_RUNNER    0xFFFFFFFFu  // Runner.Worker itself (infra traffic)
#define STEP_ORD_PREDAEMON 0xFFFFFFFEu  // worker children that predate cargowall

struct step_state {
    __u32 worker_tgid;   // Runner.Worker global tgid (0 = not discovered)
    __u32 enabled;       // 0 = feature off, all step hooks no-op
    __u64 next_ordinal;  // next step ordinal, atomically incremented
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct step_state);
    __uint(max_entries, 1);
} map_step_state SEC(".maps");

// tid → step ordinal. Keyed by thread id (not tgid) so lookups from any hook
// use the calling thread directly; every task inherits its tag at fork and
// drops it at exit, so per-tid entries stay bounded by live task count.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 32768);
} map_task_step SEC(".maps");

// map_sock_step (socket cookie → step ordinal) lives in verdict.h, which
// the verdict reads it through.

// map_task_nspid (global tid → daemon-namespace tgid) lives in
// sock_owner.h, with sock_owner_pid, which reads it.


// Helper: copy the calling thread's step tag, if it has one, onto a socket
// cookie, over whatever tag it had. Used by the connect/sendmsg hooks
// below; cw_cg_sock_new in stepbpf.c tags the same way at birth. So a
// socket's tag is the step of the last tagged thread to connect it (TCP
// and UDP, and ping from 6.1: before that a ping connect runs no hook) or
// to send on it as UDP through an address or IP-level control messages
// (IP_TTL, IP_PKTINFO and the like run the sendmsg hook even on a
// connected socket), and until then of the thread that created it. Raw
// and ping sends, raw connects, and untagged threads never re-tag. The
// verdict judges a socket by its tag's step, so for TCP and UDP the step
// whose thread aimed a socket is the step judged.
// Steps of one job that share a socket are beyond it: an unconnected UDP
// socket two steps' threads send on, whose tags can cross between one's
// send and the other's packet, or a ping or raw socket one step aims and
// another made. They share a uid and the workspace, and the job is the
// boundary between them.
static __always_inline void step_tag_socket(__u64 cookie) {
    __u32 sk = 0;
    struct step_state *st = bpf_map_lookup_elem(&map_step_state, &sk);
    if (!st || !st->enabled)
        return;
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    __u32 *ord = bpf_map_lookup_elem(&map_task_step, &tid);
    if (ord)
        bpf_map_update_elem(&map_sock_step, &cookie, ord, BPF_ANY);
}


// Helper: check audit mode and return appropriate action. audit_mode_active
// (map_audit_mode) lives in verdict.h, shared with the cgroup hook; only the
// TC action constants are TC-specific.
static __always_inline int check_audit_or_block(void) {
    return audit_mode_active() ? TC_ACT_OK : TC_ACT_SHOT;
}

// Helper: rate-limit mid-stream drop events per IPv4 destination tuple.
// A concurrent lookup/update race across CPUs costs at most one duplicate
// event — not worth an atomic.
static __always_inline int midstream_should_emit(__u32 dst_ip_nbo, __u16 dst_port, __u8 proto, __u8 tier) {
    struct port_key key = {
        .ip = dst_ip_nbo,
        .port = dst_port,
        .proto = proto,
        .step_tier = tier
    };
    __u64 now = bpf_ktime_get_ns();
    __u64 *last = bpf_map_lookup_elem(&map_midstream_seen, &key);
    if (last && now - *last < MIDSTREAM_EMIT_INTERVAL_NS)
        return 0;
    bpf_map_update_elem(&map_midstream_seen, &key, &now, BPF_ANY);
    return 1;
}

// Helper: rate-limit mid-stream drop events per IPv6 destination tuple.
static __always_inline int midstream_should_emit_v6(const __u8 dst_ip6[16], __u16 dst_port, __u8 proto, __u8 tier) {
    struct port_key_v6 key;
    __builtin_memset(&key, 0, sizeof(key));
    __builtin_memcpy(key.ip, dst_ip6, 16);
    key.port = dst_port;
    key.proto = proto;
    key.step_tier = tier;
    __u64 now = bpf_ktime_get_ns();
    __u64 *last = bpf_map_lookup_elem(&map_midstream_seen_v6, &key);
    if (last && now - *last < MIDSTREAM_EMIT_INTERVAL_NS)
        return 0;
    bpf_map_update_elem(&map_midstream_seen_v6, &key, &now, BPF_ANY);
    return 1;
}

// Helper: submit an event for IPv4. icmp, when not NULL, is copied into
// src_ip6 (see struct icmp_detail); flags say what of it is set.
static __always_inline void submit_event_v4_icmp(struct __sk_buff *skb, __u32 src_ip, __u32 dst_ip, __u16 src_port, __u16 dst_port, __u8 ip_proto, __u8 is_allowed, __u8 flags, const struct icmp_detail *icmp) {
    struct blocked_event *evt = bpf_ringbuf_reserve(&map_events, sizeof(*evt), 0);
    if (evt) {
        __builtin_memset(evt, 0, sizeof(*evt));
        evt->ip_version = 4;
        evt->allowed = is_allowed;
        evt->ip_proto = ip_proto;
        evt->flags = flags;
        evt->src_ip = src_ip;
        evt->dst_ip = dst_ip;
        evt->src_port = src_port;
        evt->dst_port = dst_port;
        if (icmp)
            __builtin_memcpy(evt->src_ip6, icmp, sizeof(*icmp));
        evt->timestamp = bpf_ktime_get_ns();
        __u64 cookie = bpf_get_socket_cookie(skb);
        __u32 *pid = bpf_map_lookup_elem(&map_sock_pid, &cookie);
        evt->pid = pid ? *pid : 0;
        __u32 *ord = bpf_map_lookup_elem(&map_sock_step, &cookie);
        evt->step_ordinal = ord ? *ord : 0;
        bpf_ringbuf_submit(evt, 0);
    }
}

static __always_inline void submit_event_v4(struct __sk_buff *skb, __u32 src_ip, __u32 dst_ip, __u16 src_port, __u16 dst_port, __u8 ip_proto, __u8 is_allowed, __u8 flags) {
    submit_event_v4_icmp(skb, src_ip, dst_ip, src_port, dst_port, ip_proto, is_allowed, flags, NULL);
}

// Helper: emit an IPv4 protocol-block event. dst_port carries the protocol
// number (userspace keys on src_port==0 && dst_port<256 to decode it). The
// denied-ICMP branch of handle_ipv4 writes the same shape itself, with its
// detail (submit_event_v4_icmp): keep the two alike.
static __always_inline void submit_protocol_block_v4(struct __sk_buff *skb, __u32 src_ip, __u32 dst_ip, __u8 ip_proto, __u8 flags) {
    submit_event_v4(skb, src_ip, dst_ip, 0, ip_proto, ip_proto, 0, flags);
}

static __always_inline int icmp_is_error(__u8 type) {
    return type == ICMP_DEST_UNREACH || type == ICMP_SOURCE_QUENCH || type == ICMP_REDIRECT ||
           type == ICMP_TIME_EXCEEDED || type == ICMP_PARAMETERPROB;
}

// Helper: EVENT_FLAG_ICMP_RAW_SOCK when the packet's socket is a full
// socket of type SOCK_RAW of family and protocol (AF_INET and
// IPPROTO_ICMP, or AF_INET6 and IPPROTO_ICMPV6), the shape of the kernel's
// own ICMP socket of that family, which sends its replies and errors; else
// 0.
// A process's raw ICMP socket has the same shape, which is why userspace
// also asks whether the socket has an owner. A forwarded packet has no
// socket here, and a frame written on an AF_PACKET socket has one of
// another family.
static __always_inline __u8 icmp_raw_sock(struct __sk_buff *skb, __u32 family, __u32 protocol) {
    struct bpf_sock *sk = skb->sk;
    if (!sk)
        return 0;
    sk = bpf_sk_fullsock(sk);
    if (!sk)
        return 0;
    if (sk->family != family || sk->type != SOCK_RAW || sk->protocol != protocol)
        return 0;
    return EVENT_FLAG_ICMP_RAW_SOCK;
}

// Helper: read what a denied ICMPv4 packet was into d, returning the
// EVENT_FLAG_ICMP* bits for what was read (0: nothing). Only ever called
// on the denied path, after the verdict, so a read that fails changes
// nothing but the event's detail. l4_offset is the ICMP header's.
static __always_inline __u8 read_icmp_detail(struct __sk_buff *skb, __u32 l4_offset, struct icmp_detail *d) {
    __u8 tc[2];
    if (bpf_skb_load_bytes(skb, l4_offset, tc, sizeof(tc)) < 0)
        return 0;
    d->type = tc[0];
    d->code = tc[1];
    if (!icmp_is_error(tc[0]))
        return EVENT_FLAG_ICMP;

    // An error quotes the IP header (and at least 8 bytes past it) of the
    // packet it answers, after its own 8-byte header.
    struct iphdr q;
    __u32 q_offset = l4_offset + 8;
    if (bpf_skb_load_bytes(skb, q_offset, &q, sizeof(q)) < 0)
        return EVENT_FLAG_ICMP;
    // Version and IHL from the first byte, not the bitfields, whose order
    // follows the target's endianness.
    __u8 q_vihl = *(__u8 *)&q;
    __u32 q_hlen = (q_vihl & 0x0F) * 4;
    if ((q_vihl >> 4) != 4 || q_hlen < sizeof(struct iphdr) || q_hlen > 60)
        return EVENT_FLAG_ICMP;
    d->quoted_proto = q.protocol;
    d->quoted_saddr = q.saddr;
    d->quoted_daddr = q.daddr;
    d->quoted = ICMP_QUOTED;
    if ((q.protocol != IPPROTO_TCP && q.protocol != IPPROTO_UDP) || (bpf_ntohs(q.frag_off) & 0x1FFF) != 0)
        return EVENT_FLAG_ICMP;
    __u16 ports[2];
    if (bpf_skb_load_bytes(skb, q_offset + q_hlen, ports, sizeof(ports)) < 0)
        return EVENT_FLAG_ICMP;
    d->quoted_sport = ports[0];
    d->quoted_dport = ports[1];
    d->quoted |= ICMP_QUOTED_PORTS;
    return EVENT_FLAG_ICMP;
}

// Helper: check if nexthdr is an IPv6 extension header
static __always_inline int is_ipv6_ext_hdr(__u8 nexthdr) {
    return nexthdr == IPPROTO_HOPOPTS ||
           nexthdr == IPPROTO_ROUTING ||
           nexthdr == IPPROTO_FRAGMENT ||
           nexthdr == IPPROTO_DSTOPTS ||
           nexthdr == IPPROTO_MH;
}

// Helper: submit an event for IPv6. icmp, when not NULL, is copied over
// src_ip and dst_ip (see struct icmp6_detail); flags say it is there.
static __always_inline void submit_event_v6_icmp(struct __sk_buff *skb, __u8 src_ip6[16], __u8 dst_ip6[16], __u16 src_port, __u16 dst_port, __u8 ip_proto, __u8 is_allowed, __u8 flags, const struct icmp6_detail *icmp) {
    struct blocked_event *evt = bpf_ringbuf_reserve(&map_events, sizeof(*evt), 0);
    if (evt) {
        __builtin_memset(evt, 0, sizeof(*evt));
        evt->ip_version = 6;
        evt->allowed = is_allowed;
        evt->ip_proto = ip_proto;
        evt->flags = flags;
        evt->src_port = src_port;
        evt->dst_port = dst_port;
        __builtin_memcpy(evt->src_ip6, src_ip6, 16);
        __builtin_memcpy(evt->dst_ip6, dst_ip6, 16);
        if (icmp)
            __builtin_memcpy(&evt->src_ip, icmp, sizeof(*icmp));
        evt->timestamp = bpf_ktime_get_ns();
        __u64 cookie = bpf_get_socket_cookie(skb);
        __u32 *pid = bpf_map_lookup_elem(&map_sock_pid, &cookie);
        evt->pid = pid ? *pid : 0;
        __u32 *ord = bpf_map_lookup_elem(&map_sock_step, &cookie);
        evt->step_ordinal = ord ? *ord : 0;
        bpf_ringbuf_submit(evt, 0);
    }
}

static __always_inline void submit_event_v6(struct __sk_buff *skb, __u8 src_ip6[16], __u8 dst_ip6[16], __u16 src_port, __u16 dst_port, __u8 ip_proto, __u8 is_allowed, __u8 flags) {
    submit_event_v6_icmp(skb, src_ip6, dst_ip6, src_port, dst_port, ip_proto, is_allowed, flags, NULL);
}

// ICMPv6 error types (RFC 4443): destination unreachable, packet too big,
// time exceeded, parameter problem. Each quotes the packet it answers.
static __always_inline int icmp6_is_error(__u8 type) {
    return type >= 1 && type <= 4;
}

// Helper: what a denied ICMPv6 packet was, into d, its type and code
// already read (tc); returns EVENT_FLAG_ICMP. Only ever called on the
// denied path, after the verdict: a read that fails changes nothing but the
// event's detail. l4_offset is the ICMPv6 header's.
static __always_inline __u8 read_icmp6_detail(struct __sk_buff *skb, __u32 l4_offset, const __u8 tc[2],
                                              struct icmp6_detail *d) {
    d->type = tc[0];
    d->code = tc[1];
    if (!icmp6_is_error(tc[0]))
        return EVENT_FLAG_ICMP;
    // An error quotes the packet it answers after its own 8-byte header:
    // the IPv6 header's next-header byte is 6 bytes in.
    __u32 q_offset = l4_offset + 8;
    __u8 q_nexthdr;
    if (bpf_skb_load_bytes(skb, q_offset + 6, &q_nexthdr, 1) < 0)
        return EVENT_FLAG_ICMP;
    d->quoted_nexthdr = q_nexthdr;
    d->quoted = ICMP_QUOTED;
    if (q_nexthdr != IPPROTO_TCP && q_nexthdr != IPPROTO_UDP)
        return EVENT_FLAG_ICMP;
    __u16 ports[2];
    if (bpf_skb_load_bytes(skb, q_offset + IPV6_HDR_LEN, ports, sizeof(ports)) < 0)
        return EVENT_FLAG_ICMP;
    d->quoted_sport = ports[0];
    d->quoted_dport = ports[1];
    d->quoted |= ICMP_QUOTED_PORTS;
    return EVENT_FLAG_ICMP;
}

// Handle IPv4 egress traffic
static __always_inline int handle_ipv4(struct __sk_buff *skb, __u32 l3_offset) {
    // Parse IP header - use load_bytes to avoid issues
    struct iphdr ip_hdr;
    if (bpf_skb_load_bytes(skb, l3_offset, &ip_hdr, sizeof(ip_hdr)) < 0)
        return check_audit_or_block();  // Block malformed packets

    // Network byte order for map lookups: LPM trie prefix matching compares raw
    // bytes from lowest address, so the most significant octet must come first.
    __u32 dst_ip_nbo = ip_hdr.daddr;
    // Host byte order for event reporting
    __u32 src_ip = bpf_ntohl(ip_hdr.saddr);
    __u32 dst_ip = bpf_ntohl(ip_hdr.daddr);
    __u8 ip_proto = ip_hdr.protocol;

    if (ip_proto != IPPROTO_TCP && ip_proto != IPPROTO_UDP && ip_proto != IPPROTO_ICMP) {
        submit_protocol_block_v4(skb, src_ip, dst_ip, ip_proto, 0);
        return check_audit_or_block();
    }

    // Calculate actual IP header length
    __u32 ip_hlen = (ip_hdr.ihl & 0x0F) * 4;
    if (ip_hlen < sizeof(struct iphdr))
        return check_audit_or_block();  // Block invalid header length
    if (ip_hlen > 60) // Max IP header length
        return check_audit_or_block();  // Block invalid header length

    // Check for IP fragmentation. The frag_off field contains:
    // - Bits 0-12: Fragment offset (in 8-byte units)
    // - Bit 13: MF (More Fragments)
    // - Bit 14: DF (Don't Fragment)
    // - Bit 15: Reserved
    // Non-first fragments (offset > 0) don't have L4 headers at the expected offset.
    __u16 frag_off = bpf_ntohs(ip_hdr.frag_off);
    __u8 is_non_first_fragment = (frag_off & 0x1FFF) != 0;

    // Initialize ports
    __u16 src_port = 0;
    __u16 dst_port = 0;
    __u8 is_tcp_syn = 0;
    __u8 is_tcp_midstream = 0;

    // Only parse L4 headers for non-fragmented packets or first fragments.
    // Non-first fragments don't contain L4 headers, so we skip parsing and
    // rely on IP-level CIDR rules (port-specific rules won't match with port=0).
    if (!is_non_first_fragment) {
        // For TC programs, we need to use load_bytes for variable offsets
        __u32 l4_offset = l3_offset + ip_hlen;

        if (ip_proto == IPPROTO_TCP) {
            struct tcphdr tcp_hdr;
            if (bpf_skb_load_bytes(skb, l4_offset, &tcp_hdr, sizeof(tcp_hdr)) < 0)
                return check_audit_or_block();  // Block malformed TCP packets
            src_port = bpf_ntohs(tcp_hdr.source);
            dst_port = bpf_ntohs(tcp_hdr.dest);
            // Read flags byte directly (offset 13 in TCP header) for portability.
            // Bitfield layout is architecture-dependent, explicit masks are not.
            __u8 tcp_flags;
            if (bpf_skb_load_bytes(skb, l4_offset + 13, &tcp_flags, 1) < 0)
                return check_audit_or_block();
            if ((tcp_flags & TCP_FLAG_SYN) && !(tcp_flags & TCP_FLAG_ACK)) {
                is_tcp_syn = 1;
            } else if ((tcp_flags & TCP_FLAG_ACK) && !(tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_RST))) {
                // Segment of an established flow: ACK set, no SYN/RST.
                // Deliberately excludes kernel RST replies to inbound port
                // scans and SYN-ACK replies to inbound handshakes — on a
                // public CI runner those arrive constantly and would be
                // misreported as killed egress connections.
                is_tcp_midstream = 1;
            }
        } else if (ip_proto == IPPROTO_UDP) {
            struct udphdr udp_hdr;
            if (bpf_skb_load_bytes(skb, l4_offset, &udp_hdr, sizeof(udp_hdr)) < 0)
                return check_audit_or_block();  // Block malformed UDP packets
            src_port = bpf_ntohs(udp_hdr.source);
            dst_port = bpf_ntohs(udp_hdr.dest);
        }
    }

    // The allow/deny decision (the job's rules, the socket's step's own,
    // then the default) is shared with cw_cg_egress via verdict.h.
    __u8 step_tier;
    __u8 allowed = verdict_allowed_v4(skb, dst_ip_nbo, dst_port, ip_proto, &step_tier);
    __u8 tier = step_tier ? EVENT_FLAG_STEP_TIER : 0;

    if (!allowed) {
        if (is_tcp_syn || ip_proto == IPPROTO_UDP) {
            submit_event_v4(skb, src_ip, dst_ip, src_port, dst_port, ip_proto, 0, tier);
        } else if (ip_proto == IPPROTO_ICMP) {
            // What the packet was, for the event only: read here, after the
            // verdict, so the allowed path costs what it did. A non-first
            // fragment has no ICMP header at its L4 offset.
            struct icmp_detail d;
            __builtin_memset(&d, 0, sizeof(d));
            __u8 detail = is_non_first_fragment ? 0 : read_icmp_detail(skb, l3_offset + ip_hlen, &d);
            detail |= icmp_raw_sock(skb, CW_AF_INET, IPPROTO_ICMP);
            // The protocol-block shape of submit_protocol_block_v4, with the detail.
            submit_event_v4_icmp(skb, src_ip, dst_ip, 0, ip_proto, ip_proto, 0, tier | detail, &d);
        } else if (is_tcp_midstream) {
            // Mid-stream TCP drop: an established connection killed because
            // its destination isn't allowed. Previously silent — invisible
            // to audit and the late-allow reconciler. Rate-limited per dst
            // tuple; non-first fragments carry no L4 header, so they stay
            // silent as before (is_tcp_midstream is never set for them).
            if (midstream_should_emit(dst_ip_nbo, dst_port, ip_proto, tier)) {
                submit_event_v4(skb, src_ip, dst_ip, src_port, dst_port, ip_proto, 0, EVENT_FLAG_MIDSTREAM | tier);
            }
        }
        return check_audit_or_block();
    }

    if (is_tcp_syn) {
        submit_event_v4(skb, src_ip, dst_ip, src_port, dst_port, ip_proto, 1, tier);
    }
    return TC_ACT_OK;
}

// Handle IPv6 egress traffic
static __always_inline int handle_ipv6(struct __sk_buff *skb, __u32 l3_offset) {
    // Parse IPv6 header (fixed 40 bytes, no variable IHL like IPv4)
    struct ipv6hdr ip6_hdr;
    if (bpf_skb_load_bytes(skb, l3_offset, &ip6_hdr, sizeof(ip6_hdr)) < 0)
        return check_audit_or_block();  // Block malformed packets

    // Extract addresses (kept in network byte order for map lookups)
    __u8 src_ip6[16];
    __u8 dst_ip6[16];
    __builtin_memcpy(src_ip6, &ip6_hdr.addrs.saddr.in6_u.u6_addr8, 16);
    __builtin_memcpy(dst_ip6, &ip6_hdr.addrs.daddr.in6_u.u6_addr8, 16);

    // Always allow IPv6 multicast (ff00::/8). This includes:
    // - NDP (neighbor discovery, router solicitation) to ff02::1, ff02::2
    // - MLD/MLDv2 (multicast listener discovery) to ff02::16
    // - Other link-local multicast infrastructure traffic
    // These often use ICMPv6 wrapped in Hop-by-Hop extension headers,
    // making protocol-based checks unreliable. Multicast is never
    // routable egress traffic, so it's safe to always allow.
    if (dst_ip6[0] == 0xff)
        return TC_ACT_OK;

    __u8 nexthdr = ip6_hdr.nexthdr;
    __u32 l4_offset = l3_offset + IPV6_HDR_LEN;
    __u8 is_non_first_fragment = 0;

    // Walk IPv6 extension header chain (max 6 iterations for verifier).
    // Extension headers we handle: Hop-by-Hop (0), Routing (43), Fragment (44),
    // Destination Options (60), Mobility (135).
    // We must walk ALL extension headers before checking the final protocol.
    #pragma unroll
    for (int i = 0; i < 6; i++) {
        if (!is_ipv6_ext_hdr(nexthdr))
            break;

        if (nexthdr == IPPROTO_FRAGMENT) {
            // Fragment header is 8 bytes: nexthdr(1) + reserved(1) + frag_off(2) + id(4)
            __u8 frag_hdr[8];
            if (bpf_skb_load_bytes(skb, l4_offset, frag_hdr, sizeof(frag_hdr)) < 0)
                return check_audit_or_block();
            nexthdr = frag_hdr[0];
            // Fragment offset is in bytes 2-3, bits 0-12 contain offset (in 8-byte units)
            // Layout: [offset:13 bits][res:2 bits][M:1 bit]
            __u16 frag_off = ((__u16)frag_hdr[2] << 8) | frag_hdr[3];
            if ((frag_off & 0xFFF8) != 0)
                is_non_first_fragment = 1;
            l4_offset += 8;
        } else {
            // Standard extension header: next_hdr(1) + len(1) + data
            // Length field = number of 8-byte units after first 8 bytes
            // Total length = (len + 1) * 8
            __u8 ext_hdr[2];
            if (bpf_skb_load_bytes(skb, l4_offset, ext_hdr, 2) < 0)
                return check_audit_or_block();
            nexthdr = ext_hdr[0];
            l4_offset += (ext_hdr[1] + 1) * 8;
        }
    }

    // ICMPv6 is judged by its destination's rules, as ICMP is on IPv4, after
    // the extension-header walk. What a host needs to stay on its link
    // always passes (icmp6_link_passes, verdict.h): any ICMPv6 to a
    // link-local destination, and neighbour discovery to a destination on
    // the uplink's link. The type of a non-first fragment, or of a header
    // that can't be read, is unknown (-1): judged, so it fails closed.
    if (nexthdr == IPPROTO_ICMPV6) {
        __u8 tc[2] = {0, 0};
        int type = icmp6_read_type(skb, l4_offset, is_non_first_fragment, tc);
        if (icmp6_link_passes(dst_ip6, type))
            return TC_ACT_OK;
        __u8 step_tier;
        if (verdict_allowed_v6(skb, dst_ip6, 0, nexthdr, &step_tier))
            return TC_ACT_OK;
        // What the packet was, for the event only, read after the verdict.
        // The protocol-block shape: src_port 0, dst_port the protocol.
        struct icmp6_detail d;
        __builtin_memset(&d, 0, sizeof(d));
        __u8 detail = type < 0 ? 0 : read_icmp6_detail(skb, l4_offset, tc, &d);
        detail |= icmp_raw_sock(skb, CW_AF_INET6, IPPROTO_ICMPV6);
        submit_event_v6_icmp(skb, src_ip6, dst_ip6, 0, nexthdr, nexthdr, 0,
                             (step_tier ? EVENT_FLAG_STEP_TIER : 0) | detail, &d);
        return check_audit_or_block();
    }

    // Only allow TCP and UDP - block other protocols
    if (nexthdr != IPPROTO_TCP && nexthdr != IPPROTO_UDP) {
        submit_event_v6(skb, src_ip6, dst_ip6, 0, nexthdr, nexthdr, 0, 0);
        return check_audit_or_block();
    }

    __u16 src_port = 0;
    __u16 dst_port = 0;
    __u8 is_tcp_syn = 0;
    __u8 is_tcp_midstream = 0;

    // Only parse L4 headers for non-fragmented packets or first fragments.
    // Non-first fragments don't contain L4 headers at this offset.
    if (!is_non_first_fragment) {
        if (nexthdr == IPPROTO_TCP) {
            struct tcphdr tcp_hdr;
            if (bpf_skb_load_bytes(skb, l4_offset, &tcp_hdr, sizeof(tcp_hdr)) < 0)
                return check_audit_or_block();  // Block malformed TCP packets
            src_port = bpf_ntohs(tcp_hdr.source);
            dst_port = bpf_ntohs(tcp_hdr.dest);
            // Read flags byte directly (offset 13 in TCP header) for portability.
            // Bitfield layout is architecture-dependent, explicit masks are not.
            __u8 tcp_flags;
            if (bpf_skb_load_bytes(skb, l4_offset + 13, &tcp_flags, 1) < 0)
                return check_audit_or_block();
            if ((tcp_flags & TCP_FLAG_SYN) && !(tcp_flags & TCP_FLAG_ACK)) {
                is_tcp_syn = 1;
            } else if ((tcp_flags & TCP_FLAG_ACK) && !(tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_RST))) {
                // Established-flow segment — see the IPv4 branch for why
                // RST and SYN-ACK replies are excluded.
                is_tcp_midstream = 1;
            }
        } else if (nexthdr == IPPROTO_UDP) {
            struct udphdr udp_hdr;
            if (bpf_skb_load_bytes(skb, l4_offset, &udp_hdr, sizeof(udp_hdr)) < 0)
                return check_audit_or_block();  // Block malformed UDP packets
            src_port = bpf_ntohs(udp_hdr.source);
            dst_port = bpf_ntohs(udp_hdr.dest);
        }
    }

    // The allow/deny decision, shared with cw_cg_egress via verdict.h —
    // see the IPv4 branch.
    __u8 step_tier;
    __u8 allowed = verdict_allowed_v6(skb, dst_ip6, dst_port, nexthdr, &step_tier);
    __u8 tier = step_tier ? EVENT_FLAG_STEP_TIER : 0;

    if (!allowed) {
        if (is_tcp_syn || nexthdr == IPPROTO_UDP) {
            submit_event_v6(skb, src_ip6, dst_ip6, src_port, dst_port, nexthdr, 0, tier);
        } else if (is_tcp_midstream) {
            // Mid-stream TCP drop — see the IPv4 branch for rationale.
            if (midstream_should_emit_v6(dst_ip6, dst_port, nexthdr, tier)) {
                submit_event_v6(skb, src_ip6, dst_ip6, src_port, dst_port, nexthdr, 0, EVENT_FLAG_MIDSTREAM | tier);
            }
        }
        return check_audit_or_block();
    }

    if (is_tcp_syn) {
        submit_event_v6(skb, src_ip6, dst_ip6, src_port, dst_port, nexthdr, 1, tier);
    }
    return TC_ACT_OK;
}

// Cgroup programs to track socket cookie → PID mapping
// These fire on connect() and have process context available
SEC("cgroup/connect4")
int cw_cg_connect4(struct bpf_sock_addr *ctx) {
    __u64 cookie = bpf_get_socket_cookie(ctx);
    __u32 pid = sock_owner_pid();
    bpf_map_update_elem(&map_sock_pid, &cookie, &pid, BPF_ANY);
    step_tag_socket(cookie);
    return 1;
}

SEC("cgroup/connect6")
int cw_cg_connect6(struct bpf_sock_addr *ctx) {
    __u64 cookie = bpf_get_socket_cookie(ctx);
    __u32 pid = sock_owner_pid();
    bpf_map_update_elem(&map_sock_pid, &cookie, &pid, BPF_ANY);
    step_tag_socket(cookie);
    return 1;
}

// sendmsg hooks for UDP sockets that use sendto()/sendmsg() without connect().
// Without these, connectionless UDP traffic won't have a cookie→PID entry.
SEC("cgroup/sendmsg4")
int cw_cg_sendmsg4(struct bpf_sock_addr *ctx) {
    __u64 cookie = bpf_get_socket_cookie(ctx);
    __u32 pid = sock_owner_pid();
    bpf_map_update_elem(&map_sock_pid, &cookie, &pid, BPF_ANY);
    step_tag_socket(cookie);
    return 1;
}

SEC("cgroup/sendmsg6")
int cw_cg_sendmsg6(struct bpf_sock_addr *ctx) {
    __u64 cookie = bpf_get_socket_cookie(ctx);
    __u32 pid = sock_owner_pid();
    bpf_map_update_elem(&map_sock_pid, &cookie, &pid, BPF_ANY);
    step_tag_socket(cookie);
    return 1;
}

SEC("classifier/egress")
int cw_tc_egress(struct __sk_buff *skb) {
    void *data_end = (void *)(long)skb->data_end;
    void *data = (void *)(long)skb->data;

    // Parse Ethernet header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return check_audit_or_block();  // Block malformed packets

    __u16 eth_proto = bpf_ntohs(eth->h_proto);
    __u32 l3_offset = sizeof(struct ethhdr);

    // Handle VLAN tags (802.1Q and 802.1ad QinQ)
    // VLAN header is 4 bytes: TPID (2) + TCI (2), inner protocol in bytes 2-3
    if (eth_proto == ETH_P_8021Q || eth_proto == ETH_P_8021AD) {
        __u8 vlan_hdr[4];
        if (bpf_skb_load_bytes(skb, l3_offset, vlan_hdr, 4) < 0)
            return check_audit_or_block();
        eth_proto = ((__u16)vlan_hdr[2] << 8) | vlan_hdr[3];
        l3_offset += 4;

        // Handle QinQ (double VLAN) - second tag after first
        if (eth_proto == ETH_P_8021Q || eth_proto == ETH_P_8021AD) {
            if (bpf_skb_load_bytes(skb, l3_offset, vlan_hdr, 4) < 0)
                return check_audit_or_block();
            eth_proto = ((__u16)vlan_hdr[2] << 8) | vlan_hdr[3];
            l3_offset += 4;
        }
    }

    if (eth_proto == ETH_P_IP)
        return handle_ipv4(skb, l3_offset);

    if (eth_proto == ETH_P_IPV6)
        return handle_ipv6(skb, l3_offset);

    // Allow non-IP protocols (ARP, etc.) - required for basic networking
    return TC_ACT_OK;
}

// IP packets that reached a Docker bridge port's ingress with no socket,
// per CPU (see cw_tc_br_stamp). The stamp rests on the kernel keeping a
// container's socket on its packets until then: a container's own flows
// keep this at 0, on whatever kernel the job runs. Packets with no socket
// by nature count too: see "Checking the premise" in design.md.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} map_br_sockless SEC(".maps");

// Bridge stamp, at a Docker bridge port's ingress: see the bridge stamp
// section of verdict.h. It stamps a packet whose socket's step has a policy, and
// clears a stamp it finds on any other; it never touches a mark that is not
// a stamp, and leaves a packet that carries one unstamped (the job's rules
// at TC, fail-closed). It counts an IP packet with no socket in
// map_br_sockless. TC_ACT_UNSPEC, not TC_ACT_OK: a marker must not end
// the port's chain. Under TCX it is TCX_NEXT, the next program's turn;
// for a direct-action cls_bpf filter, classification goes on to the next
// filter; at the end of either the packet passes.
SEC("classifier/br_stamp")
int cw_tc_br_stamp(struct __sk_buff *skb) {
    if (!step_rules_enabled)
        return TC_ACT_UNSPEC;
    __u64 cookie = bpf_get_socket_cookie(skb);
    if (!cookie && (skb->protocol == bpf_htons(ETH_P_IP) || skb->protocol == bpf_htons(ETH_P_IPV6))) {
        __u32 k = 0;
        __u64 *n = bpf_map_lookup_elem(&map_br_sockless, &k);
        if (n)
            *n += 1;
    }
    __u32 policy = cookie ? cookie_step_policy(cookie) : POLICY_JOB;
    __u32 mark = skb->mark;
    __u8 ours = (mark & STEP_STAMP_MASK) == STEP_STAMP_MAGIC;
    if (policy != POLICY_JOB && policy <= STEP_STAMP_POLICY_MAX && (mark == 0 || ours))
        skb->mark = STEP_STAMP_MAGIC | policy;
    else if (ours)
        skb->mark = 0;
    return TC_ACT_UNSPEC;
}

// Handle ingress traffic - currently just allows everything
SEC("classifier/ingress")
int cw_tc_ingress(struct __sk_buff *skb) {
    // Allow all ingress traffic
    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
