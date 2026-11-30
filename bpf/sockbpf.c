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
// A process's ICMP packet still shows no owner at TC in these cases, and
// pkg/events then takes a reply or error for the kernel's answer to inbound
// traffic: a socket opened before the hook attached; an owner evicted from
// map_sock_pid, an LRU map that later connects and sends refill, with no
// step tag beside it; and a frame written on an AF_PACKET socket, which
// passes no inet socket hook but crosses TC egress. The step tag needs
// nothing here: stepbpf.c's sock_create hook already tags every socket at
// birth when step attribution is on.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "sock_owner.h"

#define SOCK_DGRAM 2
#define SOCK_RAW 3
#define IPPROTO_ICMP 1
#define IPPROTO_ICMPV6 58

SEC("cgroup/sock_create")
int cw_cg_sock_icmp(struct bpf_sock *ctx)
{
    // Every TCP and UDP socket on the machine passes here: leave at once.
    __u32 type = ctx->type;
    if (type != SOCK_RAW) {
        if (type != SOCK_DGRAM)
            return 1;
        __u32 protocol = ctx->protocol;
        if (protocol != IPPROTO_ICMP && protocol != IPPROTO_ICMPV6)
            return 1;
    }
    __u64 cookie = bpf_get_socket_cookie(ctx);
    __u32 pid = sock_owner_pid();
    bpf_map_update_elem(&map_sock_pid, &cookie, &pid, BPF_ANY);
    return 1;  // never refuses a socket
}

char _license[] SEC("license") = "GPL";
