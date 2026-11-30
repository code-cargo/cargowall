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

// Who owns a socket: the map the cgroup hooks record it in, and the pid
// they record. Shared by tcbpf.c (whose collection owns the maps) and
// sockbpf.c (loaded beside it, on the same maps).

#ifndef CARGOWALL_SOCK_OWNER_H
#define CARGOWALL_SOCK_OWNER_H

// LRU hash map: socket cookie → PID (populated by cgroup programs, read by
// TC). The PID is numbered in the daemon's pid namespace when the step
// tracker is running — see map_task_nspid — so userspace can resolve it.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, __u32);
    __uint(max_entries, 65536);
} map_sock_pid SEC(".maps");

// global tid → tgid as numbered in the daemon's pid namespace. Maintained
// by stepbpf.c (fork/exit tracepoints plus the task iterator that seeds
// pre-existing tasks); empty when step attribution is off. Kernel-side
// identity stays global everywhere — this table exists so the pid handed
// to userspace is one it can look up in its own /proc, which differs from
// the global number whenever cargowall runs inside a container (ARC
// runners). Keyed by tid so any thread resolves its process.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 32768);
} map_task_nspid SEC(".maps");

// Helper: the calling thread's process id as userspace should see it — the
// daemon-namespace tgid when the step tracker has translated this task,
// the global tgid otherwise (identical outside a pid namespace, and the
// best available answer while step attribution is off).
static __always_inline __u32 sock_owner_pid(void) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = (__u32)pid_tgid;
    __u32 *ns = bpf_map_lookup_elem(&map_task_nspid, &tid);
    return ns ? *ns : (__u32)(pid_tgid >> 32);
}

#endif
