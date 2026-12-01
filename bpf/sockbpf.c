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

// The owner of a ping or raw socket. The connect and sendmsg hooks in
// tcbpf.c record a socket's owner in map_sock_pid, but a ping or raw send
// passes neither, so a denied ICMP packet's event had no process. This
// hook records it when such a socket is created. It is its own collection,
// loaded beside tcbpf's on the same maps, so a kernel that refuses it
// loses only the ICMP sender's name: never the TC program or the other
// hooks.
//
// With the hook attached, a raw ICMP socket with no owner is the kernel's
// own, and pkg/events drops its replies and errors without a denial. A
// process's raw ICMP socket is still taken for the kernel's when it was
// opened before the hook attached, or when its owner was evicted from
// map_sock_pid, an LRU map that later connects and sends refill, with no
// step tag beside it. The step tag needs
// nothing here: stepbpf.c's sock_create hook already tags every socket at
// birth when step attribution is on.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "sock_owner.h"

// SOCK_DGRAM, SOCK_RAW and IPPROTO_ICMP come from vmlinux.h; these are uapi macros.
#define CW_AF_INET6 10
#define CW_IPPROTO_ICMPV6 58


SEC("cgroup/sock_create")
int cw_cg_sock_icmp(struct bpf_sock *ctx)
{
    // Every TCP and UDP socket on the machine passes here: leave at once.
    __u32 type = ctx->type;
    // ICMPv6 sockets, ping or raw, are left out: ICMPv6 always passes and
    // makes no event, so nothing would read their owners. A raw IPv6 socket
    // of any other protocol can make a protocol block, and keeps its owner.
    __u32 protocol = ctx->protocol;
    if (type == SOCK_RAW) {
        if (ctx->family == CW_AF_INET6 && protocol == CW_IPPROTO_ICMPV6)
            return 1;
    } else if (type != SOCK_DGRAM || protocol != IPPROTO_ICMP) {
        return 1;
    }
    __u64 cookie = bpf_get_socket_cookie(ctx);
    __u32 pid = sock_owner_pid();
    bpf_map_update_elem(&map_sock_pid, &cookie, &pid, BPF_ANY);
    return 1;  // never refuses a socket
}

char _license[] SEC("license") = "GPL";
