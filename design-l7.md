<!--
The L7 rationale lives here rather than in design.md: design.md keeps a
one-paragraph summary and links here. Cross-references to "design.md" below
mean that file, not this one.
-->

# L7 destination-identity enforcement (TLS SNI / HTTP Host / QUIC)

The L3/L4 verdict allows a destination IP. A hostname rule resolving to a
shared CDN/edge IP (Cloudflare, Akamai, Fastly) therefore opens that `/32` for
**every** tenant behind it: an attacker who registers their own domain on the
same CDN reaches the already-allowed edge IP, and the L4 verdict cannot tell
the two apart. This layer pins *which* hostname a flow to a DNS-derived IP may
reach. It never widens an L4 verdict — only narrows one.

## Where it runs

At `cgroup_skb/egress` only (`bpf/sni.h`, `#included` by `originbpf.c`), as a
narrowing filter after the L4 allow. TC is post-NAT with no socket and no
reassembly path, so it cannot compute an L7 verdict; it stays the run-wide L4
backstop. If the cgroup hook (or the L7 layer on it) cannot come up at
startup, what happens depends on the rung, the same rule design.md records for
container attribution, which rides the same hook: under an enforce `--tls-sni`
rung (which requires `--container-egress=enforce`) startup fails rather than
run with the shared-edge hole open; under `--tls-sni=observe` the loss warns,
the run continues on TC's L4-only verdict, and the job summary lists the
posture as not applied. `postureLedger.lose` (`cmd/postures.go`) is the one
place that decides.

## Kernel and oracle

The kernel decides WHETHER a segment needs adjudication — scope check, identity
gate, per-flow state — never WHO is allowed. Anything that opens an identity (a
ClientHello, an HTTP request line, a QUIC Initial, whose AES-GCM the verifier
will never accept) it copies to a ringbuf and, under enforce, drops. The oracle
(`pkg/origin/l7.go`, parsing via `pkg/sni`) reassembles the handshake, matches
the recovered name against policy, and writes the verdict into `map_l7_flow`;
the client's retransmit is then admitted or dropped by the kernel.

**A verdict can land while the kernel is still committing the punt it
answers.** The kernel submits a punt, then `l7_commit_pending` looks the flow
entry up and writes `PENDING` unless it finds a terminal verdict; a verdict
landing between that lookup and the update is overwritten. The kernel's
re-lookup narrows that window and can't close it. For QUIC the oracle repairs
it already: a retransmitted Initial is never deduplicated, so it re-punts and
the oracle re-asserts the decided verdict (`reassertVerdict`). A TCP retransmit
has the punt's sequence number and length, so the kernel deduplicates it and
nothing reaches the oracle: the connection stalled with every retransmit
dropped, about one fresh connection in 1,300 in a VM stress run. So after
writing a TCP verdict the oracle reads the entry back about 5 ms, 150 ms and a
second later (`pkg/origin/l7_recheck.go`): the clobbering update follows within
the rest of one run of the kernel program, a client's first retransmit comes no
sooner than 200 ms, and the last read catches a commit delayed by a preempted
or starved vCPU before the client's later retransmits. It writes the verdict
again only when the entry is `PENDING` with the deciding punt's sequence number
(so it is that punt's own commit, and no further punt is on its way) and the
oracle's record for the flow is still the cycle that decided it, or is gone,
evicted from a full table: a punt processed since would have made a new one.
The first read is unlocked, since nearly every one finds the verdict in place;
one showing the deciding punt's `PENDING` takes the oracle's lock, reads again,
checks the record and writes under it, so no later cycle is decided in between.
Under observe nothing is queued: the kernel passes a `PENDING` flow's packets
there, and its next segment re-punts. Anything else is left alone: a
`NEED_HELLO` belongs to a later connection of the socket, and a `PENDING` of
another sequence number to a later connection or a later segment of this one,
whose stale punt the re-assert path handles; the old verdict on a later
connection's entry would admit a first flight nobody adjudicated. Each stage's
queue is bounded by how long entries stay in it (16,384 verdicts a second times
its span, at least 1,024) and never blocks the punt reader. No kernel change
was needed, so no verifier budget is spent.

This narrows the race to what it cannot reach, and those residuals are counted
rather than silent: a commit delayed past the last read still strands its
connection; a read or repair write that fails (other than a missing entry,
which is an eviction) is counted `verdict_rechecks_failed`, warned once, and
read again at the next stage while there is one; a re-check a full queue drops
is counted `verdict_rechecks_dropped_unchecked` or `_checked` and warned once;
and a later connection's SYN or punt landing between the read and the write, a
window of one map update, is the same one `writeFlowState` leaves.
`verdicts_repaired` counts the repairs, `verdict_rechecks_unowned` those of
them made with no oracle record left, on the oracle's teardown line with the
others.

**There is deliberately no in-kernel name match.** An earlier inline TLS fast
path over a name-keyed allow map was removed: a no-expiry kernel name cache is
a weaker second copy of the matcher, and every lifecycle it lacked — derived
TTLs, policy reload, mixed allow/deny ports, per-IP pinning — had to be
re-imposed on it, several times wrongly. One policy plane means the matcher's
answer under the live rules is the only answer. The cost is one retransmit RTO
per new TLS flow, which HTTP, QUIC, split hellos and derived targets paid
anyway. It also means no path bypasses the matcher, which is what makes the
pinning measurement below complete by construction.

## What counts as policy

The same two tiers the DNS query gate applies: hostname rules first, then CNAME
targets derived from allowed responses (`Server.DerivedAllowPorts`), with an
explicit deny beating both. The second tier is not optional — a client that
legitimately dialed a CNAME target directly presents that *target* as its
SNI/Host, which matches no rule, and a rules-only matcher would deny every such
flow. Derived names are port-scoped by the ports they inherited from their
origin, and expire exactly when the derived TTL does.

A flow from a step's socket adds a third: that step's own rules and CNAME
chains (`Server.StepAllowPorts`), after the job's tiers and never past a job
deny, so a step reaches a shared edge address by the names its rules allow and
no others. Which step is the kernel's answer, not the oracle's: each punt
carries the step policy the socket is judged by, read with the punt
(`l7_event.step_policy`), because a binding landing between the punt and a
userspace lookup would judge an unbound flow by a step's rules. A step's DNS
installs are scoped as the job's are, once the firewall admits one and before
any of it is written; one whose scope can't be written is withheld rather than
opened unscoped. Step scopes take room only in the steps' share of each scope
map, what the job's reservation leaves, so they can't fill it under the job,
which keeps room for at least 4096 addresses. The replay after a scope flush
scopes them again, and withdraws a step's install it can't, or one whose step
allows none of the names it was installed for any more, and scopes the address
on its kept installs' ports alone. SCOPE IFF BOUND holds for them as for the
job: an address with no forward-resolution evidence for its name is installed
unscoped. The scope holds for every flow to the address: a job flow there,
through a job CIDR allow say, must present a name the job's tiers allow, as at
an address a job hostname resolves to. Steps are bound to their policies only
while L7 runs, so a step's installs are always scoped; under
`--tls-sni=observe`, which drops nothing, a bound step's exposure at a shared
edge address is the job's own there, no more.

A single-label SNI no tier allows can still pass at a public address an
allowed name resolved to; see Bare-label SNI below.

A duplicate-SNI hello (two `server_name` extensions, or two `host_name` list
entries) is rejected as malformed rather than resolved first- or last-wins:
with two names in flight, the enforcer and the server could pick different
ones, which is the shared-edge swap this layer exists to close.

## Identity is per connection — and for QUIC, per attempt

**TLS.** The SNI is fixed at the handshake, so the connection's first
adjudicated identity governs it.

**A TCP socket can carry more than one connection.** It can disconnect
(`connect` with `AF_UNSPEC`) and connect again under the same cookie, to the
same destination, so its flow key outlives a connection. Every
connection-opening SYN therefore parks the flow `NEED_HELLO` whatever its entry
said, and a SYN carrying data (TCP Fast Open) is judged as the new
connection's first flight. The punt that opens a connection's first flight
carries `L7_PUNT_F_NEW_CONN`, so the oracle starts a cycle of its own for it
instead of treating it as a stale punt of the decided one, and a verdict is
never written over a `NEED_HELLO` entry parked after the punt it answers,
which belongs to a later connection of the socket. (A `NEED_HELLO` from before
the punt is the connection's own: the kernel submits the punt before it moves
the entry to `PENDING`.) A verdict governs one connection, never the next one
on the socket.

**HTTP** gets the same contract deliberately: the first request's `Host` pins
the connection. Re-adjudicating every request line was tried and removed — the
kernel can only classify one segment's leading bytes, so a pipelined request
mid-segment always evaded it while honest clients paid the false positives. The
**keep-alive Host change is therefore a documented residual**, subsuming the
mid-segment one: it covers accidental cross-tenant reuse only as far as real
clients do it (connection pools key by host), and the strong guarantee remains
TLS SNI. The parser still rejects smuggling shapes (duplicate `Host`, obs-fold,
Host/target mismatch) on the adjudicated request.

**QUIC** cannot use per-connection state alone: one UDP socket can carry a
second QUIC connection whose Initial names a different tenant, and the flow key
cannot tell them apart. The Initial's Destination Connection ID is therefore
the connection-attempt identity in EVERY flow state, for every version the
decryptor supports (v1, v2, draft-29 — pinned kernel↔userspace by test). The
kernel stamps it when a punt opens a cycle; the oracle writes it back with BOTH
terminal verdicts; an Initial whose DCID disagrees re-enters adjudication with
a fresh budget whatever the prior verdict was. ALLOWED must not admit an
unadjudicated SNI, and DENIED — a map entry with no TTL — must sentence one
attempt, not every later connection on the socket. A matching DCID rides its
verdict, because re-pinning would drop the connection's only copies forever.

The identity is the exact DCID, **not a hash**: the client picks it, so a
folded identity is forgeable — a second connection could search for a colliding
value (a 32-bit fold is seconds of local compute) and ride the verdict with its
SNI never parsed.

## The coalesced walk

The Initial need not be the first packet of the datagram. A UDP datagram may
coalesce several QUIC packets (RFC 9000 §12.2) and a receiver processes each
one it can, so a naive first-packet check is evaded by prepending a
0-RTT/Handshake header. Both the kernel gate and the userspace decryptor
therefore walk the coalesced packets, skipping decodable non-Initial long
headers by their Length, and do **not** stop at the first Initial — anything
coalesced behind an adjudicated one would otherwise ride its verdict.

**One datagram, one connection.** Every long-header packet must carry the same
DCID, which RFC 9000 §12.2 already requires of senders, so no conformant client
is refused. That one rule covers both a second Initial under a different DCID
and a 0-RTT/Handshake belonging to some other connection. Packets with the
*same* DCID are one attempt — a ClientHello spanning several Initials rides
together.

**The cap is verifier budget, not protocol shape.** `L7_QUIC_MAX_COALESCED`
(pinned equal to `sni.MaxCoalescedPackets`) costs ~20k of `cw_cg_egress`'s
1M instruction limit per rung. Raising it to 12 took the program from 236k to
450k on a 6.8 kernel and past 1,000,001 on the newer kernel CI runs — where it
fails to load and the whole cgroup hook, L4 enforcement included, does not
attach. Under an enforce rung of either flag that fails startup; under observe
the run continues without the hook and the job summary lists the posture as
not applied. Measure on CI's kernel before changing it.

**Verified once, not once per caller state.** The adjudicator used to be
`__always_inline`, which meant the verifier re-walked all of it for every
distinct state that reached the call — and the IPv6 extension-header walk
produces several, so the v6 path cost 2.7x the v4 path for identical code. On
the 6.17 kernel CI uses, the inlined program verified in 657,658 instructions;
on kernel 6.6 (Blacksmith runners), whose verifier prunes fewer states, it ran
past the 1M limit and the hook did not load. `l7_adjudicate` is now a global
function (non-static, never inlined): the verifier checks its body once against
abstract arguments and callers pay only for the call. Measured with
`TestVerifierBudget`: 114,097 on 6.17, 52,049 on 6.6. Four things follow from
that shape and must stay true:

- Its arguments are the skb context and scalars (the scratch slot index),
  which global functions have accepted since kernel 5.6, under the 5.8 floor.
  A pointer-to-struct argument would have needed kernel 5.12 and dropped 5.8
  and 5.10 hosts off the hook, so the scratch is looked up inside the function
  by index instead.
- Its return is an unknown scalar to the caller, so `l7_with_scratch` compares
  it to zero; a cgroup_skb program has to prove its exit value is in [0, 3].
- A global function's frame adds to its caller's against the 512-byte BPF
  stack, and the two came to 640. `struct l7_scratch` — the L7 context, the
  flow key and value temporaries, the QUIC walk's buffers — therefore lives in
  a per-CPU map (`map_l7_scratch`), bringing the chain to 280+192. Two slots,
  chosen by a per-CPU depth counter: a cgroup_skb egress program can be
  re-entered on the same CPU by a softirq (a retransmit timer's `ip_output`
  while a process-context send is mid-program), and the inner run must not
  overwrite the outer's state. Interrupt nesting is LIFO, so a plain increment
  and restore suffices. Anything new that needs more than a few bytes of state
  goes in the scratch struct, not on the stack.
- The depth restore is owned by `l7_with_scratch`, the one function that runs
  after a slot is acquired. Depth is sticky per CPU: a path that returns between
  the acquire and the restore leaks an increment, and after two leaks every
  later packet on that CPU takes the no-slot path, L7 never runs there again
  until the process restarts, and the packets pass. The hooks only fill the
  family-specific part of the context.

The daemon logs each program's `processed_insns` at startup (`BPF program
verified`, or `BPF program rejected by the verifier` with the count the kernel
got to), `make verifier-budget` prints them for the local kernel, and
`TestVerifierBudget` trips at 80% of the limit. CI's kernel is not the
strictest one we support, nor the most lenient: with the inlined adjudicator,
6.6 rejected what 6.17 verified in 657k; with the global function, 6.6
verifies the same program in 52k where 6.17 takes 114k. So the test runs on
more than CI's kernel: the `verifier-budget` workflow boots ci-kernels 5.15
(GitLab SaaS), 6.6 (Blacksmith) and the newest LTS in microVMs and fails a PR
that crosses the tripwire on any of them.

**Uncertainty.** A datagram the walk cannot resolve — an unskippable header
(unknown version, Retry) *before* any Initial, still-skippable packets past the
cap, or mixed connection IDs — is dropped with **no flow state**, and that check
runs *before* the per-flow terminal ladder so an already-ALLOWED flow cannot
short-circuit past it. One shape is deliberately tolerated: an unskippable
packet *behind* a found Initial ends the walk cleanly, because a receiver that
cannot parse a coalesced packet cannot reach anything after it either — this is
the greased reserved-version trailer real clients append. The uncertain drop is
not an adjudication punt (which would park the flow PENDING on a sample the
oracle may resolve to "no Initial", stranding the socket) but it does emit a
report-only refusal record.

Consequently **every QUIC sample the oracle receives carries an Initial the
kernel recognized**, so a datagram the decryptor then finds no Initial in is
kernel/parser drift and fails closed with a record. A datagram the walk clears
of any Initial — short headers, a lone Handshake/0-RTT — carries no
first-flight identity and is never punted or budgeted: on a PENDING flow it
fails closed, and with no flow state it rides as established traffic, exactly
as TLS post-handshake records do.

## GSO batches

At `cgroup_skb/egress` a UDP GSO batch (`UDP_SEGMENT`, which quic-go and
Chromium both use) arrives as ONE skb spanning every datagram of the send: this
hook runs in `ip_finish_output`, before `ip_finish_output_gso` splits it. The
walk models a single datagram, so two things follow.

A first flight padded across N Initial datagrams walks as N packets rather than
N datagrams, so a ClientHello needing a fifth datagram — reachable with a
post-quantum key share plus ECH — exceeds the cap and is refused. That fails
closed, and fixing it means a cheaper walk, not more rungs.

The second is why `l7_quic_gso_tail` exists. The walk's answer describes only
the bytes it reached, and a short header legitimately ends a datagram (RFC 9000
§17.3: no Length, runs to the end), so the walk can stop well before the end of
a batch while the stack still emits the remaining segments as datagrams of
their own. A "no Initial here" answer covering part of a send is not an answer
about the send. Every segment boundary past the walk must therefore start with
a short header too; a long header there is uncertain and fails closed, since it
means an identity-bearing datagram sits in bytes nothing classified. Bulk 1-RTT
GSO (every segment a short header) is untouched.

## Fail-closed posture

A punted flow is dropped and the decision awaits the oracle (one retransmit RTO
per new flow). The rejected optimistic alternative — pass the first flight,
kill on deny — leaks the whole pre-verdict flight (initcwnd ≈ 14.6 KB, up to a
64 KB GSO super-skb) of attacker-controlled bytes to an arbitrary CDN-fronted
endpoint, which is the exact channel this feature closes. LRU eviction, a full
ringbuf and an exhausted punt budget therefore all deny.

The one deliberate exception is the identity gate's **no-state arm**:
continuation bytes on a flow with no map entry (a pre-existing connection at
attach, an LRU-evicted verdict) pass rather than kill a live allowed session.
For QUIC, that is datagrams carrying no Initial identity. For TLS, it is a
connection whose socket has already had data acknowledged (`bytes_acked` past
the SYN's byte, read with `bpf_tcp_sock`): its bytes continue a connection
rather than open it. Its segments can start anywhere in a record, and a
retransmit starts where the original did, so a per-segment first-byte test
would kill it at its first segment that starts mid-record. Its segments ride
the L4 verdict instead, never adjudicated. No entry is written for it: the
socket's counter answers for each segment, and a socket that disconnects and
connects again starts that counter from zero. A TLS socket that has had no
data acknowledged is judged by its first byte as before: a ClientHello is
adjudicated, a record header rides, and anything else is refused. HTTP keeps
the first-byte gate whatever the socket has sent, because a new request line
on a kept-alive connection still carries a Host to adjudicate.

It is a documented residual, identical in class for both protocols: traffic
on a connection L7 never saw open reaches this arm without an adjudicated
first flight. At a real shared edge such packets belong to no connection and
die at the terminator — the identity-bearing first flight is what routes, and
that is always adjudicated. What riding gives up is adjudicating a
segment-leading ClientHello on such a flow: a no-entry TLS flow whose socket
has had data acknowledged. Only connections L7 never saw open, or whose entry
was evicted, are no-entry flows, so nothing changes for a flow L7 saw open and
still holds; and the first-byte test it replaces never bound a sender in
control of its own writes.

## Scope maps are rebuilt, not patched

`map_l7_scope`/`_v6` (which destinations are L7-governed at all) have no expiry
and no per-name reverse index, so a policy reload flushes them wholesale and
re-warms both allow tiers from the tracked-hostname replay. A dropped rule's
IPs stop being governed, and dead entries cannot accumulate until the
fixed-size maps fill — which would silently fail OPEN every newly resolved
destination (a full map warns loudly and counts; capacity is 16k per family).
The brief unscoped window between flush and re-warm fails toward the pre-L7
posture, only on reload.

The flush and the re-warm are **one indivisible step**. The replay re-scopes
only from the firewall-installed allow tiers, so `ApplyRulesToTrackedHostnames`
refuses to run — flushing nothing — if called before `SetFirewall`. Otherwise
the flush would wipe every scoped destination with nothing to restore it,
turning SNI enforcement off for the rest of the run while the daemon still
reported L7 active. The flush drains via batch map operations (a handful of
syscalls for a full 16k map, versus two per entry) so it does not stall the
DNS-resolution scope writes it briefly locks out.

## Mode ladder and rollout

An independent `L7_MODE` gate (OFF/OBSERVE/ENFORCE) lets L7 be dark-launched
while origin enforcement is already on. The ENFORCE drop still defers to
`audit_mode_active()` exactly as `verdict_action` does, so audit mode remains
the run's single source of truth for "log, never block".

Rollout is observe-first (`--tls-sni=observe`): parse, punt and emit
`l7_would_block` telemetry without dropping, so the would-deny set and the
first-segment parse coverage can be measured on real CI before
`--tls-sni=enforce` turns drops on. QUIC is **parsed, not blocked** — Initial
keys derive deterministically from the client's Connection ID plus a public
per-version salt (RFC 9001), so HTTP/3 keeps working; an unknown QUIC version
fails closed.

## Observability

Identity-gate refusals open no adjudication cycle, so their incidence is
measured by counters logged at teardown, split so the observe-first rollout
stays legible:

- A **fresh** refusal (the flow's SYN was seen, so this is a genuine first
  flight) counts `L7_STAT_GATE_REFUSED` **and** emits a report-only audit
  record — `l7_blocked` under enforce, `l7_would_block` under observe —
  carrying a snippet of the refused bytes and the cookie→pid/step attribution,
  so an operator debugging a hung `ssh.github.com:443` or a QUIC-version drop
  sees more than an L4 ALLOW.
- A **no-state** refusal (no SYN, and a socket that has had no data
  acknowledged: a connection opened just before attach, or a first flight
  whose entry was evicted) counts a separate `L7_STAT_GATE_NO_STATE`, so it
  cannot make `GATE_REFUSED` unreadable as the number the enforce decision
  rests on. It emits a refusal record with the `NO_STATE` flag, reported with
  reason `no_state`, at most once per flow every 10s: its retransmits are
  refused every RTO, and one record is what makes the stall visible.
- A segment of a TLS connection met mid-stream that rides counts
  `L7_STAT_CONTINUATION` (`no_state_continuation` at teardown).

A per-rule `l4-only` opt-out is future work, to add only if the measured
incidence warrants it. It does not exist yet; do not document it as available.

## Ports

Adjudication is port-scoped by construction: the scope bits mean TCP/443 = TLS,
TCP/80 = Host, UDP/443 = QUIC, and `l7_narrow_scope` narrows on proto+port. So
every other port on a scoped IP — `ssh.github.com:22`, SMTP, DNS — stays
governed by the L4 verdict alone.

The TLS and Host dimensions additionally cover the **CDN alternate ports**
(`l7_alt_https_port` / `l7_alt_http_port` in `bpf/sni.h`, mirrored by
`bpf.AltHTTPSPorts` / `bpf.AltHTTPPorts`): the big CDNs terminate the *same
shared edge* on 2053/2083/2087/2096/8443 and 2052/2082/2086/2095/8080/8880. An
all-ports hostname allow opens the edge `/32` on every port, so scoping only
the canonical pair would govern the identity on 443/80 while leaving the same
edge L4-only everywhere else it terminates TLS.

Those ports are **lenient**, unlike 443/80: a first flight there that is not
TLS/HTTP passes to the L4 verdict (counted as `L7_STAT_ALT_UNGATED`) rather
than failing closed, because the shared-edge concern applies only to flows that
actually speak the protocol, and a non-TLS service on `:8443` is the same
L4-governed residual as `ssh.github.com:22`. **UDP alternate ports are
deliberately not covered**: the QUIC walk fails closed on an uncertain datagram
in every flow state, and softening that per-port would carve a hole in the
invariant rather than close one. HTTP/3 on an alternate port stays L4-only.

## Per-IP binding (`--tls-sni=enforce-pinned`)

Name matching alone answers "is this name allowed *somewhere*", which makes an
allowed name a **passphrase that opens every L7-scoped IP**: an attacker with a
server at any scoped address — reached via a broad CIDR, an auto-added infra
allow, or a stale allowlist entry — connects presenting an allowed SNI, their
own server ignores it, and the flow is admitted. This dimension additionally
requires the presented name to be one this daemon *saw resolve to that
destination* (`Manager.NameResolvedToIP`, fed by `RecordForwardResolution` and
CNAME-chain hops). Forging that means making a legitimate name
**forward-resolve** to the attacker's address through our proxy — DNS
hijacking, a far higher bar than owning a tenant on a shared edge.

**Only forward resolution is evidence.** Reverse DNS is excluded:
`UpdateDNSMapping` is also called with names recovered from PTR lookups
(`resolveDestination`'s lazy `LookupAddr`, the startup sweep, `ForwardMatchIP`
attribution), and a PTR record is controlled by whoever holds the destination
IP. Had those seeded the store, an attacker could set `PTR(their-IP) =
allowed.example`, let the blocked-event pipeline late-allow and scope their own
address, and then be admitted under that SNI — forging the binding with a record
they already own. PTR names still drive display attribution; they never mint
binding evidence.

**Scope iff bound.** `dns.RegisterL7Identity` is the only writer of
`map_l7_scope` and refuses to scope an IP the binding store cannot vouch for.
So an IP is L7-scoped *because* a name forward-resolved to it, and every
destination the matcher sees has a non-empty binding set — by construction,
not by every caller remembering. The cost is the honest residual: **a
destination we cannot bind stays L4-governed.** Startup pre-population
therefore records its Phase-1 answers as forward resolutions — they are forward
lookups of rule names through the system resolver, the same evidence class as
the proxy's own answers — rather than leaving IPs live processes already use
un-scopeable. The one exception is a name the proxy itself answers from
resolved's local state: pre-population records through
`dns.Server.RecordSystemCacheAnswer`, so the proxy's own policy applies — a tracked
alias (`_gateway`, the machine's own name) is an address no peer presents by that
name, mapped for attribution but minting no evidence and staying L4-governed; a
loopback listener (`_localdnsstub`) is recorded nowhere, so the replay can never
write the stub's own address.

**Lifecycle.** The store is count-bounded LRU with refresh-on-use, deliberately
not TTL-swept: the L4 and `map_l7_scope` entries it gates never expire, so an
evidence-only expiry would deadlock a long-lived cached-IP client into a
`name_not_at_ip` deny it cannot self-heal (nothing re-resolves, so nothing
re-records). The caps also bound the many-names-to-one-edge shape this feature
targets, so DNS queries under a wildcard allow cannot grow the store without
limit.

The remaining gap is a client that reached an address our proxy never saw for
that name, so the dimension is **always measured and separately gated**: with
`--tls-sni=observe` or `=enforce` it reports `l7_would_block` with reason
`name_not_at_ip` and drops nothing. That rate is what decides whether
`=enforce-pinned` is safe to enable; enabling it only turns the would-narrow
outcome into a deny.

## Bare-label SNI

Some clients dial a dedicated host by address and present an opaque
per-machine label as the SNI. Depot's CLI does this: its API hands back a
builder's address and a `ServerName` such as `kq563vfqzm`, and the CLI dials
the address over mutual TLS with that label. No rule can name the label, and
it changes per machine, so every such flow to a scoped builder address was
denied `name_mismatch`.

`config.L7Policy.MatchName` passes one as `bare_label` when the presented name
matches none of the allow tiers, no deny rule covers it on this port, and all
of these hold (`bareLabelAdmitted`):

1. it is a single label: no dot (pkg/sni has already lowercased it and
   stripped a trailing dot);
2. it is a TLS or QUIC SNI, not an HTTP Host (`L7Request.SNI`, set by the
   oracle from the flow's parsed protocol);
3. the destination is globally routable (`globallyRoutable`): not private,
   loopback, link-local, unique-local or carrier-grade NAT
   (`config.LocalAddress`), nor in a special-purpose range the public
   internet does not route (0/8, 192.0.0/24, the documentation ranges,
   198.18/15, 240/4, 64:ff9b:1::/48, 100::/64, 2001::/23, 2001:db8::/32). A
   NAT64 address (64:ff9b::/96) is judged by the IPv4 address it carries, so
   an internal ingress reached through DNS64 is no more public than it is;
4. some name the binding store holds for this destination is allowed on this
   port and protocol by the tiers a presented name goes through: the job's
   rules (and not denied by them on this port), the derived CNAME set, or the
   flow's step policy (`Manager.BoundNameAllowed`, over a reverse index of the
   binding store kept in step at every write and eviction).

The argument is the one pinning rests on: a shared edge routes by the
presented DNS name, and a bare label names no tenant there, while condition 4
means the address itself is one an allowed name forward-resolved to. A bare
label a hostname rule names goes through the ordinary tiers, a dotted name
that matches nothing is still `name_mismatch`, and `no_name` and `ech` are
unchanged. Reverse names still mint no binding evidence, so an address
known only by a confirmed reverse name cannot satisfy condition 4 (and is not
scoped in the first place).

Conditions 2 and 3 go beyond what the issue asked for, deliberately. A
plain-HTTP shared edge can route a single-label Host to another tenant (an
S3 website endpoint serves the bucket the Host names), so the Host dimension
keeps the old behaviour. Inside a private network a shared ingress commonly
serves single-label virtual hosts (`vault`, `grafana`) routed by SNI;
admitting a bare label there would reopen exactly the swap this layer closes.

The pass is reported, since no rule names what it admitted: an `l7_passed`
audit record with `l7_reason=bare_label`, the presented label in `l7_name`
and the usual identity fields, and one Info line in the ops log, once per
destination and label (a bounded set, which starts over past 4,096 pairs),
so a client that connects per request does not flood the job's log tail. It is
telemetry in every posture, never a block or a would-block: the audit
normalization leaves `blocked`/`would_deny` false, the summary neither counts
nor pushes it nor suggests it, and OTLP skips it as it skips `l7_would_block`.

What it leaves open: at a public address an allowed name resolved to, any
bare label passes, so a server there that routes by single-label SNI could be
reached by a label the policy never named. That is a host-local routing
choice of a server the policy already trusts by name, not a shared edge's.

## Residual risk, stated honestly

This pins *which* name a flow reaches, never *what* is sent there. Open by
construction:

- **Exfil to a genuinely allowed origin** (a gist, a registry, a telemetry
  endpoint the run allows). The same class as the cross-step DNS channel
  design.md concedes: the verdict sees destination identity, not intent.
- **Wildcard and CNAME allows admit every name under them**, including names
  the operator does not control — the shape to weigh before writing a rule over
  a provider's shared domain, and the reason the infra auto-allow set is worth
  reading. L7 adds nothing over L4 here, and neither does the per-IP binding,
  since whoever owns such a name owns its DNS. Narrowing it needs
  provider-account binding, not a destination check.
- **Client-supplied ECH** to an ECH-enabled edge also fronting an allowed name:
  the inner SNI is invisible on the wire. Stripping DNS ECH configs only stops
  honest clients; there is no wire-layer defense. Accepted, not scheduled.
- **The datapath admits a flow, not the bytes it adjudicated.** Under enforce
  the adjudicated first flight is dropped; what reaches the destination is the
  retransmit, admitted on flow state without re-parsing (re-parsing would drop
  the connection's only copies forever). The guarantee is therefore over the
  flow's adjudicated identity, not over every byte later delivered on it. Not
  closable within drop-and-punt: verifying the admitted bytes
  means hashing the whole flight in-kernel, a per-byte loop the verifier
  rejects at these sizes, and `cgroup_skb` cannot buffer and reinject. It costs
  a *deliberately malicious* client, so L7 still holds against the
  misconfiguration and shared-edge cases it was built for, and observe mode is
  unaffected. Closing it needs a terminating proxy, which this design is not.
- **Non-TLS on 443, no-SNI clients, HTTP/1.0 without Host**: fail closed. See
  Ports above for what is and is not governed.
- **Versions the decryptor lacks, at an edge that supports them.** The walk
  tolerates an unskippable packet behind a found Initial so real clients can
  grease with a reserved-version trailer, which means it cannot distinguish
  that grease from a genuine future-version Initial. Closing it would forbid
  greasing or require decrypting versions we do not support. A datagram of such
  a version on its own is still refused outright, and the gap shrinks as the
  version table tracks deployed versions.

**Revisit only with a new mechanism**: provider-account binding, or in-kernel
QUIC-Initial parsing to drop the userspace round trip. No credible defense
against client-supplied ECH is currently known.
