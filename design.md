# Design

Dual-stack (IPv4/IPv6) egress firewall using TC eBPF filtering and a cgroup_skb hook for the L3/L4 verdict, an optional L7 layer that pins the TLS SNI / HTTP Host / QUIC name of flows to shared edge IPs (see "L7 destination-identity enforcement"), cgroup socket hooks for PID tracking, an integrated DNS proxy for JIT hostname resolution, and an audit mode for log-only operation.

## Key Features

- **Dual-Stack L4 Firewall**: Filters TCP and UDP traffic on both IPv4 and IPv6
- **Protocol Handling**: Judges ICMP and ICMPv6 by the destination's rules, as TCP and UDP are, and blocks other protocols; passes IPv6 multicast (`ff00::/8`), ICMPv6 to link-local, and neighbour discovery to a destination on the uplink's link (`map_onlink_v6`); passes non-IP traffic (ARP)
- **DNS Proxy with JIT Resolution**: Intercepts DNS queries and updates firewall rules in real-time
- **Hostname Glob Patterns**: `*` (one label) and `**` (one or more labels) wildcards for matching dynamic hostnames
- **DNS Query Filtering**: Blocks queries for non-allowed domains to prevent DNS tunneling
- **Port-Specific Rules**: Granular port-based filtering including wildcard CIDRs (`0.0.0.0/0`, `::/0`)
- **LPM Trie Optimization**: Separate IPv4 and IPv6 longest-prefix-match tries for efficient CIDR lookups
- **Process/PID Tracking**: Cgroup socket hooks map socket cookies to PIDs for per-process attribution
- **Audit Mode**: Log-only mode — events are emitted but traffic is never dropped
- **Audit Logging**: NDJSON log file with structured event records
- **Real-time Monitoring**: Ring buffer event stream with notification deduplication via state machine
- **DNS LRU Cache**: 10,000-entry cache with lazy TTL eviction
- **VLAN Support**: Handles 802.1Q and QinQ (802.1ad) tagged frames
- **Docker Integration**: Listens for container DNS on addresses it adds to `lo`, configures daemon DNS
- **GitHub Actions Integration**: Auto-infrastructure discovery, nftables DNS redirect, sudo lockdown
- **Kubernetes Integration**: Search domain stripping, configurable upstream DNS

## Architecture Overview

```mermaid
flowchart TD
    APP[Application]
    UP[Upstream DNS]

    subgraph "User Space"
        DNS["DNS Proxy<br/>LRU Cache · Query Filter<br/>127.0.0.1:53"]
        UC[CargoWall Controller]
        CM[Config Manager]
        FW[Firewall Manager]
        EH[Event Handler]
        NT[Notification Tracker]
        AL[Audit Logger]
    end

    subgraph "Kernel Space"
        EG[cw_tc_egress<br/>Egress Classifier]
        CG["Cgroup Hooks<br/>connect4/6, sendmsg4/6, sock_create"]
    end

    subgraph "eBPF Maps"
        CIDRS["CIDR LPM Tries<br/>IPv4 + IPv6"]
        PORTS["Port Maps<br/>IPv4 + IPv6"]
        CFG["Config Maps<br/>default action, audit mode"]
        SP[map_sock_pid<br/>Socket→PID LRU]
        RB[map_events<br/>Ring Buffer]
    end

    SM[State Machine]

    APP -->|DNS Query| DNS
    DNS -->|Response| APP
    DNS -->|Cache Miss| UP
    UP -->|Response| DNS
    DNS -->|Check Domain| CM
    DNS -->|JIT Update| FW

    UC --> CM
    UC --> FW
    CM --> FW
    FW -.->|Update| CIDRS
    FW -.->|Update| PORTS
    UC -.->|Set| CFG

    CG -.->|Write| SP
    EG -->|Read| SP
    EG -->|Lookup| CIDRS
    EG -->|Lookup| PORTS
    EG -->|Lookup| CFG
    EG -->|Emit| RB

    EH <-.->|Read| RB
    EH --> AL
    EH --> NT
    NT -->|Notify| SM
```

## Packet Processing Flow (eBPF TC Egress)

### Main Dispatch

```mermaid
flowchart TD
    Start([Packet Arrives])
    ParseEth[Parse Ethernet Header]
    IsVLAN{802.1Q<br/>VLAN Tag?}
    StripVLAN[Read VLAN TCI<br/>Advance l3_offset +4]
    IsQinQ{QinQ<br/>Second Tag?}
    StripQinQ[Read Inner TCI<br/>Advance l3_offset +4]
    CheckProto{EtherType?}

    IPv4Path[Handle IPv4]
    IPv6Path[Handle IPv6]
    AllowOther([Allow Packet<br/>TC_ACT_OK])

    Start --> ParseEth
    ParseEth --> IsVLAN
    IsVLAN -->|Yes| StripVLAN
    StripVLAN --> IsQinQ
    IsQinQ -->|Yes| StripQinQ
    StripQinQ --> CheckProto
    IsQinQ -->|No| CheckProto
    IsVLAN -->|No| CheckProto
    CheckProto -->|ETH_P_IP| IPv4Path
    CheckProto -->|ETH_P_IPV6| IPv6Path
    CheckProto -->|Other<br/>ARP, etc.| AllowOther
```

### IPv4 Path

```mermaid
flowchart TD
    ParseIP[Parse IPv4 Header<br/>Validate IHL]
    IsFrag{Fragmented?<br/>Non-first frag}
    AllowFrag([Allow Fragment<br/>TC_ACT_OK])
    IsTCPUDP{Protocol?}
    BlockProto[Emit Protocol Block Event]
    BlockShot([Block<br/>TC_ACT_SHOT])
    ParsePorts[Extract src/dst Ports]

    LPMLookup["LPM Trie Lookup<br/>map_cidrs (job policy, dst_ip/32)"]
    HasRule{Found<br/>Matching<br/>CIDR?}

    IsPortSpecific{port_specific<br/>flag set?}
    CheckPort["Check Port Map<br/>map_ports (rule's network,<br/>host_bits, port, proto)"]
    HasPortRule{Found<br/>Port Rule?}

    CheckWildcard["Check Wildcard<br/>map_ports (0.0.0.0:port)"]
    HasWildcard{Found<br/>Wildcard?}

    CheckDefault["Check Default Action<br/>map_default_action"]
    IsAllowed{action == allow?}

    AuditCheck{Audit Mode?<br/>map_audit_mode}
    EmitAllow[Emit Allowed Event<br/>with PID from map_sock_pid]
    EmitBlock[Emit Blocked Event<br/>with PID from map_sock_pid]
    EmitAudit[Emit Blocked Event<br/>with PID from map_sock_pid]
    Allow([Allow Packet<br/>TC_ACT_OK])
    Block([Block Packet<br/>TC_ACT_SHOT])
    AuditAllow([Audit: Allow Packet<br/>TC_ACT_OK])

    ParseIP --> IsFrag
    IsFrag -->|Yes| AllowFrag
    IsFrag -->|No| IsTCPUDP
    IsTCPUDP -->|Other| BlockProto
    BlockProto --> BlockShot
    IsTCPUDP -->|TCP/UDP| ParsePorts

    ParsePorts --> LPMLookup
    LPMLookup --> HasRule
    HasRule -->|Yes| IsPortSpecific
    HasRule -->|No| CheckWildcard

    IsPortSpecific -->|No| IsAllowed
    IsPortSpecific -->|Yes| CheckPort
    CheckPort --> HasPortRule
    HasPortRule -->|Yes| IsAllowed
    HasPortRule -->|No| CheckWildcard

    CheckWildcard --> HasWildcard
    HasWildcard -->|Yes| IsAllowed
    HasWildcard -->|No| CheckDefault

    CheckDefault --> IsAllowed
    IsAllowed -->|Yes| EmitAllow --> Allow
    IsAllowed -->|No| AuditCheck
    AuditCheck -->|Enforce| EmitBlock --> Block
    AuditCheck -->|Audit| EmitAudit --> AuditAllow
```

### IPv6 Path

```mermaid
flowchart TD
    ParseIPv6[Parse IPv6 Header<br/>Fixed 40 bytes]
    IsMulticast{"Multicast?<br/>ff00::/8"}
    AllowMcast([Allow Multicast<br/>TC_ACT_OK])

    WalkExtHdr["Walk Extension Headers<br/>(max 6 iterations)<br/>Hop-by-Hop, Routing,<br/>Fragment, Dest Options,<br/>Mobility"]
    IsICMPv6{ICMPv6?}
    LinkPasses{"Link-local dst, or<br/>NDP (133-137) to a dst<br/>in map_onlink_v6?"}
    AllowICMP([Allow<br/>TC_ACT_OK])
    JudgeICMP{"Allowed by the rules<br/>under the ICMP key<br/>(port 0), as IPv4 ICMP?"}
    IsTCPUDP{TCP/UDP?}
    BlockProto[Emit Protocol Block Event]
    BlockShot([Block<br/>TC_ACT_SHOT])
    ParsePorts[Extract src/dst Ports]

    LPMLookup["LPM Trie Lookup<br/>map_cidrs_v6 (job policy, dst_ip6/128)"]
    HasRule{Found<br/>Matching<br/>CIDR?}

    IsPortSpecific{port_specific<br/>flag set?}
    CheckPort["Check Port Map<br/>map_ports_v6 (rule's network,<br/>host_bits, port, proto)"]
    HasPortRule{Found<br/>Port Rule?}

    CheckWildcard["Check Wildcard<br/>map_ports_v6 (:::port)"]
    HasWildcard{Found<br/>Wildcard?}

    CheckDefault["Check Default Action<br/>map_default_action"]
    Decision["Same decision tree as IPv4<br/>(action → audit check → emit event)"]

    ParseIPv6 --> IsMulticast
    IsMulticast -->|Yes| AllowMcast
    IsMulticast -->|No| WalkExtHdr
    WalkExtHdr --> IsICMPv6
    IsICMPv6 -->|Yes| LinkPasses
    LinkPasses -->|Yes| AllowICMP
    LinkPasses -->|No| JudgeICMP
    JudgeICMP -->|Yes| AllowICMP
    JudgeICMP -->|"No: the event carries<br/>icmp6_detail"| BlockProto
    IsICMPv6 -->|No| IsTCPUDP
    IsTCPUDP -->|Other| BlockProto
    BlockProto --> BlockShot
    IsTCPUDP -->|TCP/UDP| ParsePorts

    ParsePorts --> LPMLookup
    LPMLookup --> HasRule
    HasRule -->|Yes| IsPortSpecific
    HasRule -->|No| CheckWildcard

    IsPortSpecific -->|No| Decision
    IsPortSpecific -->|Yes| CheckPort
    CheckPort --> HasPortRule
    HasPortRule -->|Yes| Decision
    HasPortRule -->|No| CheckWildcard

    CheckWildcard --> HasWildcard
    HasWildcard -->|Yes| Decision
    HasWildcard -->|No| CheckDefault
    CheckDefault --> Decision
```

## eBPF Map Data Structures

```mermaid
classDiagram
    class Rule_Key {
        +uint32 prefixlen
        +uint32 policy
        +uint32 ip
    }

    class Rule_Key_V6 {
        +uint32 prefixlen
        +uint32 policy
        +uint8 ip[16]
    }

    class LPM_Val {
        +uint8 action
        +uint8 port_specific
        +uint8 host_bits
        +uint8 pad
    }

    class Rule_Port_Key {
        +uint32 policy
        +uint32 ip
        +uint16 port
        +uint8 proto
        +uint8 host_bits
    }

    class Rule_Port_Key_V6 {
        +uint32 policy
        +uint8 ip[16]
        +uint16 port
        +uint8 proto
        +uint8 host_bits
    }

    class Port_Val {
        +uint8 action
        +uint8 pad[3]
    }

    class Blocked_Event {
        +uint8 ip_version
        +uint8 allowed
        +uint8 pad1[2]
        +uint32 src_ip
        +uint32 dst_ip
        +uint16 src_port
        +uint16 dst_port
        +uint8 src_ip6[16]
        +uint8 dst_ip6[16]
        +uint64 timestamp
        +uint32 pid
        +uint32 _pad2
    }
    note for LPM_Val "host_bits: 32 (128 for v6) minus the prefix length, 0 = host route\na port-specific rule's port entries are keyed by its network address + host_bits\nthe verdict masks dst by the matched rule's host_bits to find them\nwildcard-port entries: ip 0, host_bits 0\nthe unspecified address is never a host entry: its port keys would be the wildcard's"
    note for Rule_Key "prefixlen: 32 policy bits + the rule's prefix length\npolicy 0 = the job's rules; every lookup matches the policy whole,\nso one policy's entries (a /0 included) never answer another's lookup"
    note for Blocked_Event "64 bytes total\nip_version: 4 or 6\nallowed: 0=blocked, 1=allowed\ntimestamp: bpf_ktime_get_ns()\npid: from map_sock_pid via socket cookie\nICMPv4 block: struct icmp_detail in src_ip6, behind EVENT_FLAG_ICMP*"

    class Default_Action {
        +uint8 action
    }
```

## DNS Proxy JIT Resolution Flow

```mermaid
sequenceDiagram
    participant App as Application
    participant DNS as DNS Proxy<br/>(127.0.0.1:53)
    participant QF as Query Filter
    participant Cache as LRU Cache<br/>(10K entries)
    participant UP as Configurable<br/>Upstream DNS
    participant CM as Config Manager
    participant FW as Firewall Manager
    participant BPF as eBPF Maps

    App->>DNS: DNS Query<br/>(e.g., github.com)

    DNS->>QF: Check domain allowed?
    alt Domain blocked
        QF-->>DNS: REFUSED
        DNS->>App: REFUSED (or allowed in audit mode)
    end

    DNS->>Cache: Lookup cached response
    alt Cache hit (TTL valid)
        Cache-->>DNS: Cached response
    else Cache miss or expired
        DNS->>UP: Forward query
        UP->>DNS: DNS Response<br/>(IPs + TTL)
        DNS->>Cache: Store response<br/>(min TTL from answers)
    end

    DNS->>CM: Check if hostname<br/>is tracked
    CM-->>DNS: Action if tracked

    alt Hostname is tracked
        DNS->>CM: Check CIDR rule conflict
        CM-->>DNS: Resolved action

        DNS->>FW: AddIP(ip, action, ports)
        FW->>BPF: Update LPM Trie
        FW->>BPF: Update Port Map
    end

    DNS->>App: DNS Response

    Note over Cache: No cleanup timer.<br/>Lazy eviction on access<br/>and LRU capacity limit.
```

## Component Responsibilities

### Firewall Manager (`pkg/firewall`)
- Writes the job's rules into the rule maps under policy 0 (`bpf.PolicyJob`). The rule maps are keyed by policy and address (`bpf.RuleKey` and friends build every key), and the verdict reads them through one function per family, `rules_v4`/`rules_v6(policy, …)` in `bpf/verdict.h`, a global BPF function the verifier walks once; the default action applies only when a policy's rules decide nothing
- Manages 8 eBPF maps: `map_cidrs`, `map_cidrs_v6`, `map_ports`, `map_ports_v6`, `map_default_action`, `map_audit_mode`, `map_events`, `map_sock_pid`
- Separate IPv4/IPv6 methods (`addCIDRv4`, `addCIDRv6`) with appropriate key types
- `SetDefaultAction(action)` — sets `map_default_action[0]` to 0 (deny) or 1 (allow)
- `SetAuditMode(enabled)` — sets `map_audit_mode[0]` to 0 (enforce) or 1 (audit)
- `AddIP(ip, action, ports)` — adds /32 or /128 entry with duplicate detection; returns whether entry was added
- `RemoveIP(ip)` — removes LPM entry and all associated port map entries
- Wildcard CIDR handling: `0.0.0.0/0` and `::/0` with specific ports add only port map entries (no LPM entry)
- A rule naming a port whose protocol cargowall doesn't know never reaches the maps as another rule (`rulePorts`), whatever its source: an allow is refused, and a deny keeps every port, the closed side, each with an Error. The loaders refuse such a port first; this guards against a gap in them
- Tracks IP-to-port associations (`ipPorts` map) for accurate cleanup on removal
- Writes each step's own rules under its policy, never policy 0: `AddPolicyIP(policy, ip, ports)` for the DNS path, and the steps' CIDR rules in `UpdateAllowlistTC`. Each (policy, IP) accumulates on its own, and step writes are charged to a step budget, each rule map's size less the job's 4096 entries (`policy.go`); the maps are sized at load for the policy's steps (`bpf.SizeRuleMaps`). Every step write is gated on the job's CIDR denies the last sync wrote, and each sync rebuilds the step tier (`stepgate.go`)
- Thread-safe with `sync.RWMutex`

### DNS Proxy Server (`pkg/dns`)
- Primary listen address `127.0.0.1:53`, with additional addresses (e.g., the container DNS listeners) via `AddListenAddr()`
- Configurable upstream DNS (e.g., `10.96.0.10:53` for Kubernetes)
- LRU cache (10,000 entries) with per-entry TTL from DNS response minimum TTL
- DNS query filtering (`EnableQueryFiltering`) — blocks queries for non-allowed domains. Only the address gate or the default action decides a reverse-lookup name, one that is or is under `in-addr.arpa` or `ip6.arpa` (`reverseNameVerdict`). A PTR query of canonical shape for an address the run already knows is allowed (`reverseQueryKnown`). Known means: one with a name, from a DNS answer, a CNAME chain from an allowed name or a confirmed reverse lookup; one inside an allow rule's CIDR, the job's or a step's; or a private, loopback, link-local, unique-local or shared-address-space (100.64.0.0/10) one, whose reverse zone resolvers serve locally (`config.LocalAddress`). Any other query for a reverse-lookup name, of any type, is refused when a deny rule matches it, and otherwise follows the default action: under a deny default it is refused with a `dns_blocked` record, under audit recorded and forwarded. That record names the address the lookup asked about as its destination IP, with no hostname, as a denial of the address would (`blockedQueryEvent`); a reverse-lookup name that names no single address keeps the name as its hostname. No hostname allow rule, step rule, CNAME allowance or search domain ever allows one, however it is written (a rule above the zones such as `arpa`, or a pattern such as `**.in-addr.*`), since none names an address. A search domain under the reverse zones is dropped at load with a warning, from every loader and the auto-added ones, the rest loading as before (`dropReverseZoneSearchDomains` for the local file and env; the CodeCargo policy loader reports it on its one search-domain Warn line, below; `AddSearchDomains` skips it with its usual warning), so one stray entry can't fail a policy's load. The answer to a PTR query never changes enforcement state (`enforcesAnswer`): no address record, CNAME target or other record in one is mapped, learned or installed. A hostname allow rule whose value is, or is under, `in-addr.arpa` or `ip6.arpa` is dropped at load with a warning, the rest loading as before (`dropReverseLookupHosts`), since it could never take effect. Other `.arpa` names, such as `home.arpa`, are judged by the rules as any other name, and deny rules are kept. CNAME targets seen in an allowed response are learned (TTL-bounded, 10,000-entry LRU), each carrying the origin rule's allow ports (UNIONed across origins via `config.UnionPorts`). A learned target is both permitted for later direct queries and, when one resolves, has its IPs written to the allow map on the inherited ports — so a chain split across query round-trips (CDN-fronted PKI that returns a different Akamai/Cloudflare variant per query, dynamic edge labels) is enforced, not just un-refused. Learning is transitive (a derived-allowed response extends the chain) but bounded: `cnameChainTargets` follows only records connected to the query name, so injected/unrelated records are ignored; depth and lifetime are bounded by the LRU and per-hop TTL. Explicit deny rules still win. The trust model is unchanged in spirit — "allowing host H allows H's CNAME chain on H's ports"; the new behavior is reassembling that chain when it spans multiple responses
- `ApplyRulesToTrackedHostnames()` — re-evaluates all accumulated IPs against current config after rule changes, and reconciles refused queries (below)
- **Late-allowed queries (`dns_query_late_allowed`, issue #119).** Query filtering arms when the proxy starts listening, but the rules it filters against arrive later — the infrastructure auto-allow set, then the fetched policy. A query for a name the run allows for its entire remaining life can therefore be REFUSED inside that window, leaving a `dns_blocked` record that reaches the SaaS as a denial the policy never intended. `pkg/events.RecentDNSBlocks` buffers refusals by name (short TTL, count-bounded — the flood it bounds is the tunneling traffic filtering exists to refuse), and `reconcileRefusedQueries` re-reports the ones a rule turns out to cover, **dated at the original refusal** so the summary supersedes every `dns_blocked` row at or before it. This is the query-side twin of the connection path's `connection_late_allowed` (#83): same shape, keyed by name instead of destination IP, triggered by the ruleset changing instead of by an address record arriving. Names still refused stay buffered until their TTL expires — a later load may yet cover them. Identity fields are degraded when two clients' refusals of the same name disagree, so a re-report never states one client's attribution as fact for another's
- Rule conflict detection: checks CIDR vs hostname action conflicts via `CheckIPRuleConflict()`; deny wins
- Kubernetes search domain stripping (`.default.svc.cluster.local`, `.svc.cluster.local`, `.cluster.local`)
- Operator search domains are validated per entry (`validateSearchDomain`: at least two labels, not a public suffix, not one of the Kubernetes suffixes). A special-use suffix that is on the PSL but can never be registered is not a public suffix here (`specialUseSuffixes`: `home.arpa`, RFC 8375), the one list the host search list uses too: a home network's hosts are named directly under it, so there is no narrower suffix to list. Unregistrable is not unresolvable: `home.arpa` is delegated to the AS112 anycast servers (blackhole-1 and blackhole-2.iana.org), so a name under it that the resolver doesn't answer itself goes on to them, as a name under an undelegated private suffix goes on to the root. A local config file or `CARGOWALL_SEARCH_DOMAINS` fails its load on the first refused entry, since the run's own operator wrote it. A CodeCargo policy drops each refused entry instead and loads the rest (`filterPolicySearchDomains`): its search domains merge down the org → repository → workflow → job chain, so refusing the policy over one entry would put every run below it on the policy-fetch failure posture. The dropped entries, those under a reverse-lookup zone included, share one Warn line, each quoted as the operator wrote it (cut to 64 bytes at a rune boundary) with a short reason, joined by `; ` (which rule refused it; at most ten named, the rest counted), logged only once the policy has loaded; a Kubernetes suffix is dropped at Info, since it is active anyway. This holds on every path a CodeCargo policy arrives by, the SaaS sidecar's extension hook (`loadHookPolicy`) included, where a refused entry used to fail startup. Every loader normalizes an entry the same way (`normalizeSearchDomain`: lowercased, trimmed of whitespace and of a trailing dot, with a leading dot) and classifies it once (`classifySearchDomain`)
- Host search-domain stripping (#127): the host's own `resolv.conf` search list (`search`/`domain`, last directive wins; read once at proxy start — it is boot-time DHCP state and a job is short-lived) is a strip-only suffix source, so `myservice.corp.lan` is judged as `myservice`. It is a separate matching candidate, not a competitor in the policy strip's longest-suffix pick: `MatchHostnameRule` folds over the name as asked, the policy strip (Kubernetes + operator suffixes, longest wins) and the host strip, so a host suffix longer than a policy suffix adds a form and never displaces the one existing rules match (a runner pod's `search runners.svc.cluster.local …` must not break rule `db.runners`). It applies on every listener — a Docker container inherits the host search list by default, and a bare rule names that host whoever asks. Never a bypass — `resolv.conf` is not operator-controlled. Why: a stub resolver tries the expanded form before the bare name, and c-ares ends its search on a REFUSED multi-label attempt, so on any host with a search list an allowed single-label name was unresolvable for c-ares clients (Node `dns.resolve*`, grpcio, curl/gRPC builds on c-ares) and every lookup logged a `dns_blocked` for a name nobody asked about. Public suffixes on the list (`com`, `co.uk`) are ignored: stripping them would let rule `foo` match `foo.com`
- Accumulates IPs per hostname across responses for round-robin DNS support
- Step tier (`steppolicy.go`): a step-allowed name's IPs go under its steps' policies, step CNAME chains are learned apart from the job's, and the query filter takes the union, after the job's deny
- Startup pre-resolution (`cmd/preresolve.go`, `--prepopulate-dns-cache`): before TC attaches, the existing connections' reverse names and systemd-resolved's cached answers for the tracked names are read from the stub side by side, then the tracked names are resolved through the proxy. It sits on the path to the ready sentinel, so its cost must not depend on the upstream: one 5s deadline covers every lookup, with 16 in flight per round, 1s per stub lookup and 2s per proxy lookup. Where both name an address, the policy's name, which rules match, must beat a PTR name, which they rarely do. Two things hold that, each enough on its own: the reverse round records only for an address with no name yet (`RecordReverseName`), and the cached answers, which overwrite, are recorded only after the reverse round has joined. What the deadline cuts off is only what pre-resolution adds, and a cut-off is logged as a Warn: existing connections to peers left unnamed keep their observed-port allows, and a name it missed resolves, and is enforced, through the proxy when next queried. A slow upstream can spend the whole deadline on the stub round and leave the proxy round nothing
- Audit logging of blocked DNS queries

### Config Manager (`pkg/config`)
- Multiple config sources with priority: API > env vars > file > protobuf hook
  - Env vars: `CARGOWALL_DEFAULT_ACTION`, `CARGOWALL_ALLOWED_HOSTS`, `CARGOWALL_ALLOWED_CIDRS`, `CARGOWALL_BLOCKED_HOSTS`, `CARGOWALL_BLOCKED_CIDRS`
  - Port format in env: `host:port1;port2` (e.g., `github.com:443;80`)
- Subdomain matching: `lb-140-82-113-22-iad.github.com` matches a `github.com` rule
- Glob pattern matching for hostnames: `*` matches one DNS label, `**` matches one or more (e.g., `actions.githubusercontent.com.*.*.internal.cloudapp.net`, `**.storage.azure.com`)
- IP-to-hostname reverse mapping via `UpdateDNSMapping()` with bounded cache (10,000 entries, 24h TTL)
- Rule conflict detection: `CheckIPRuleConflict()` finds most specific CIDR by prefix length, checks port overlap, deny wins
- `EnsureDNSAllowed(ips)` — adds /32 allow rules on port 53 for upstream DNS IPs
- `EnsureInfraAllowed(ips, ports)` — adds allow rules for infrastructure (Azure IMDS, K8s API, etc.)
- `EnsureHostnameAllowed(hostname)` — adds hostname allow rule for auto-discovered infrastructure
- Per-step allow rules (`steps`, `steprules.go`), validated strictly at load; `MatchStepHostname` matches each step's rules on their own, and the job's matchers never see them
- A local config file (`LoadConfig`, `localfile.go`) is read strictly, since it's hand-written and a loose read is wider than it reads: the top level must be an object, with nothing after it; every key, at every level, must be exactly one of `FirewallConfig`'s JSON keys, each given once (Go's decoder would fill a field from another case and merge a repeated key); every port entry needs a known protocol and `ports` can't be an empty list; a rule resolve would drop (an unknown type, a CIDR that doesn't parse, a pattern that doesn't compile) fails the load rather than vanishing; and a job rule's action must be allow or deny. A rule for the unspecified address with ports is still dropped with a warning. The SaaS and environment loaders are unchanged
- A config file that is there and doesn't load refuses startup (`cmd/localconfig.go`), as a fail-closed posture's loss does (`refused=config` in the failure sentinel, exit status 3), when the local configuration applies: no CodeCargo policy loaded and the run isn't in policy lockdown. That holds for a file `--config` names, which must also be there, and for one at the default path; only no file at the default path leaves deny-all. In CI mode an environment configuration comes first: with any of its variables set to more than whitespace, no file is read (one at the default path is logged as ignored), and one that doesn't load, or one beside a file `--config` names, is refused the same way

### Event Handler (`pkg/events`)
- Processes both blocked and allowed events from ring buffer (`ip_version`, `allowed`, ports, IPs)
- PID tracking: reads `pid` field (populated by cgroup programs via `map_sock_pid`), resolves process name from `/proc/<pid>/comm`
- Lazy reverse DNS: bounded tracker (10,000 IPs), PTR lookups with a 500ms timeout, one at a time per IP, falling back to forward-matching tracked hostnames. A lookup that settles (a name, NXDOMAIN, or an empty answer) is final for the run. A failed one (timeout, SERVFAIL, a network error) leaves the IP eligible again, for a denial only, after a backoff that starts at 2s and doubles, up to 6 lookups in all. The first lookup runs while the event is prepared; a retry runs on one background worker behind a 16-slot queue (a retry that finds it full is dropped, and the next denial asks again), so retries cost the TC reader nothing; the name a retry finds lands in the DNS cache, and the next denial (the client's SYN retransmit) late-allows from it. The queue is a plain FIFO with no per-IP fairness: many unnamed IPs whose lookups fail slowly can keep it full, and a legitimate IP's retries are then dropped, so it falls back to the single lookup it had before retries; each of those IPs stops after its 6 lookups, so this lasts only while new ones keep arriving. The lookups denials cost are bounded per network (`reverseDNSBudget`): at most 2 distinct addresses per IPv4 /24 and per IPv6 /48, and 256 IPv4 and 64 IPv6 addresses in a run, the families counted apart. A local address (`config.LocalAddress`) is never counted, since its reverse zone is served locally and the job's own reverse lookups of it are answered without limit. A retry of an address already looked up costs nothing more. An address past a cap goes unnamed with no lookup, so one only a reverse name could allow stays blocked; each cap is logged at Info once (per network, and per family's run cap). Lookups for allowed connections, which only label them, and the startup round over existing connections, which runs before any job step, aren't counted. A reverse name, from these lookups or from the startup round over existing connections, is recorded only for an IP with no name yet (`config.Manager.RecordReverseName`), and a queued retry for an IP named meanwhile settles without a lookup: a PTR name is the destination's own claim and never replaces a forward one. The cap is per tracker entry: an IP evicted at the 10,000 bound starts over
- ICMPv6 egress is judged by the destination's rules, as ICMP is on IPv4: `verdict_allowed_v6` looks it up under the ICMP key (port 0), so a rule that allows ICMP allows ICMPv6 to its IPv6 addresses, and `pkg/firewall` writes IPv6 ICMP entries as it does IPv4's. What a host needs on its link always passes: multicast (ahead of the protocol check), ICMPv6 to link-local (`fe80::/10`), and neighbour discovery (types 133–137) to a destination in `map_onlink_v6`. That map is the uplink's own view, from its routes, not its addresses (RFC 5942: an address's prefix length does not put the prefix on the link; the kernel adds a route for a prefix that is): each unicast route out of the TC interface or a master above it (a bridged uplink's addresses and routes are its top master's), its destination when that hop has no gateway, and its gateway as a /128 when it has one (single or multipath next hop), since a gateway is a neighbour even when it is in no prefix (`default via … onlink` on a /128-addressed interface). An on-link route shorter than /32 is left out, and said once at Info: it is a routing shortcut (`2000::/3 dev eth0`, the split default `::/1` and `8000::/1`, a zero-length route), not a link, and taking it would let neighbour discovery to most of the Internet pass unjudged. A cached entry in the dump (a path-MTU or redirect exception, `RTM_F_CLONED`) is never taken: it is a /128 for one destination however far off, and would defeat that floor. A prefix inside a shorter one in the set (a gateway in the link's /64) is left out, as the shorter one covers it and the map holds 256. Only masters are followed: an interface stacked on the TC interface that is not its master (a VLAN or macvlan holding the address while TC sits on the parent) is not, and attaching to that interface itself is what covers it. `network.WatchOnLinkV6` lists the routes over rtnetlink and lists them again after any IPv6 route event or lost events, whatever interface it names: what a notification says is not enough (a replaced route names only the new one; a dump a concurrent change made inconsistent is repaired by that change's own event). It lists at once, so one change reaches the map with no delay, then reads on until the events have been quiet for 100 ms (1 s at most, so steady churn still converges) and lists once more if any came: a burst costs two listings. Puts come before deletes, so a gateway's /128 and the /64 that covers it never both miss. A listing that fails redials its socket, since a dump that failed part-way leaves its reply behind. A listing or write that fails is logged once per failing spell, and tried again at the next event or every 10 s, whichever comes first. The set follows the uplink's routes, so whoever can change those can widen it. What the map misses is judged by policy, and that costs this: a neighbour that solicits this host from an address outside the map gets no advertisement unless a rule allows ICMP to it, so it can't resolve this host, and the drop is not reported (it is the kernel's own neighbour discovery; an Info line says it). This host's own resolution, by multicast, still works. A watch that can't start is logged once at Warn, an empty set once at Info. A packet whose ICMPv6 type can't be read (a non-first fragment, a truncated header) is judged, so it fails closed. A denied ICMPv6 packet's event carries `struct icmp6_detail` over the event's `src_ip` and `dst_ip`: its type and code, and for an error (1–4) the quoted packet's next header and, for TCP or UDP directly after the quoted IPv6 header, its ports
- ICMP detail: a denied ICMPv4 packet's event carries its type and code, and for an error (types 3, 4, 5, 11, 12) the protocol, addresses and TCP/UDP ports of the packet it quotes, which on this host's egress is one the host received. `cw_tc_egress` reads them only on the denied path, after the verdict, into `src_ip6` (unused on an IPv4 event) behind `EVENT_FLAG_ICMP`, with the detail's own `quoted` bits saying which of the quoted packet's fields were read; a read that fails leaves the event without detail and the verdict as it was. They show on the "Protocol blocked" line (`icmp_type`, `icmp_code`, `icmp`, `triggered_by`), in the audit record's `icmp` object, in OTLP's `cargowall.icmp.*` and in the summary's row
- The kernel's ICMP answer to inbound traffic, and its own ICMPv6 neighbour discovery to a destination off the link, is not a denial: a denied ICMPv4 reply (0, 14, 16, 18, 43) or error (3, 4, 5, 11, 12) (`events.ClassifyICMP`), or ICMPv6 echo reply (129), error (1–4) or neighbour discovery (133–137, its own kind) (`events.ClassifyICMPv6`), sent on a socket of the kernel's own ICMP socket's shape (a raw ICMP socket of its family, `AF_INET` with `IPPROTO_ICMP` or `AF_INET6` with `IPPROTO_ICMPV6`, which `cw_tc_egress` reads from `skb->sk` through `bpf_sk_fullsock` and reports as `EVENT_FLAG_ICMP_RAW_SOCK`), with no owner recorded (no pid, no step tag), and none after container enrichment, which can restore an evicted owner from the flow's origin record. It applies only where every raw ICMP socket a process could send it on would have an owner: `cw_cg_sock_icmp` is attached, at a point that sees every socket that sends through this TC hook (`podenv.Shape.RootSeesEverySocket`: the machine's root, not a private cgroup namespace or a tree that isn't ours). It applies in either mode (the owner's decision, 2026-11-30): the datapath treats the packet as any denial, dropped under enforcement and passed under an auditing policy, and in neither is it reported. Such a candidate is prepared without naming its destination, so an unreported one costs no reverse lookup; one that enrichment finds an owner for is named as any denial is. It writes no audit record (no block and no would-block), sends no notification and is not buffered for late-allow, as TCP's RST and SYN-ACK answers aren't. The kernel's unicast neighbour probe goes only to a neighbour something already sent to, whose own packet is judged and reported, and its advertisement answers a solicitation that arrived, so neither is the job's. The first such packet to each of a dozen destinations is logged at Info, worded by the mode and the kind (`ICMP reply to inbound traffic dropped`, `ICMPv6 neighbour discovery to a destination off the link dropped`, or `… passed (audit mode)`, with `denial=false`), then one Info line says the rest go to Debug, and the hook's detach logs the run's totals, dropped and passed apart. Everything else stays a protocol block: a request (8, 10, 13, 15, 17, 42) or another type, a packet whose type couldn't be read, any packet without the flag (a forwarded one has no socket at TC, an `AF_PACKET` frame has another family), an owned one, and every ICMP packet where owners can't be complete (the hook absent, or a scoped shape, which its Info line says). Limits. Still reported as blocks: a container's own kernel's answers, which reach the host's TC forwarded, and a non-first fragment of the kernel's answer. Taken for the kernel's and left unreported: a process's raw ICMP socket made before the hook attached, or whose owner the LRU `map_sock_pid` evicted with no step tag beside it (an eviction its sender can bring about on purpose by opening and connecting sockets; keeping the owner in socket-local storage, `BPF_MAP_TYPE_SK_STORAGE`, which lives and dies with the socket, would remove that limit); the host's own answer to a packet whose source a sender forged (a container has `CAP_NET_RAW` by default), which carries bytes that sender chose to the forged address; and neighbour discovery a process crafts on such a raw socket. Under enforcement each of these is dropped and unreported; under an auditing policy it leaves the machine and is unreported, a trade the owner accepted for audit mode on 2026-11-30
- Late-resolved IP addition: if a blocked event resolves to an allowed hostname, adds the IP to the firewall on the fly
- Audit logging via `AuditLogger` — NDJSON with `would_deny`/`blocked` flags based on audit mode
- Notification deduplication: one notification per unique destination (`hostname:port` or `ip:port`) via `NotificationTracker`
- Event fan-out: `AuditLogger` also tees every event (after mode-flag normalization) to registered `EventSink`s; sinks must not block. With an empty path it acts as a file-less event hub, so sinks work without `--audit-log`

### OTLP Exporter (`pkg/otlp`)
- Streams every audit event to an OTLP/HTTP logs endpoint as one log record per event, enabled iff the standard `OTEL_EXPORTER_OTLP[_LOGS]_ENDPOINT` env var is set
- Hand-rolled exporter — no OpenTelemetry SDK dependency. The log data types come from `go.opentelemetry.io/proto/otlp` (the `common`, `resource` and `logs` packages only). A program that also links the SDK shares those registered descriptors; a second copy under the same proto paths, as the earlier vendored one was, panics at init
- The two collector messages (`ExportLogsServiceRequest`, `ExportLogsServiceResponse`) are encoded by hand with `protowire` (`pkg/otlp/wire.go`): their generated package also holds the gRPC stubs and grpc-gateway handler, and importing it would link grpc. Tests pin the encoding to the generated messages' bytes and check that the collector package isn't linked
- `http/protobuf` transport only; misconfiguration (e.g. `OTEL_EXPORTER_OTLP_PROTOCOL=grpc`) logs a warning and disables export without affecting the firewall
- Delivery is best-effort by design: bounded queue (2048) with non-blocking enqueue so the ring-buffer reader and DNS handler never stall; batches of 512 records or 5s; jittered exponential backoff on 429/5xx honoring `Retry-After`; drops (counted and logged) rather than backpressure
- Shutdown flushes queued events with a 5s-bounded context before the audit logger closes

## eBPF Programs

| Program | Attach Type | Purpose |
|---------|------------|---------|
| `cw_tc_egress` | TC (classifier/egress) | Main egress filter — IPv4/IPv6 packet classification and filtering |
| `cw_tc_ingress` | TC (classifier/ingress) | Defined but not attached; stub that allows all traffic |
| `cw_cg_connect4` | cgroup/connect4 | Maps IPv4 TCP socket cookie → PID |
| `cw_cg_connect6` | cgroup/connect6 | Maps IPv6 TCP socket cookie → PID |
| `cw_cg_sendmsg4` | cgroup/sendmsg4 | Maps IPv4 UDP socket cookie → PID |
| `cw_cg_sendmsg6` | cgroup/sendmsg6 | Maps IPv6 UDP socket cookie → PID |
| `cw_cg_sock_icmp` | cgroup/sock_create (sockbpf.c, separate collection on tcbpf's `map_sock_pid` and `map_task_nspid`) | Maps a ping (`SOCK_DGRAM` with `IPPROTO_ICMP` or `IPPROTO_ICMPV6`) or raw socket's cookie → PID at creation, since neither passes the connect or sendmsg hooks; every other socket returns at once. Optional: a kernel that won't load or attach it costs the ICMP sender's name and one Info line, and every denied ICMP packet is then reported as before, the kernel's answers included. A socket made before it attached stays unrecorded |
| `cw_step_fork` / `cw_step_exit` | tp_btf/task_newtask, tp_btf/sched_process_exit (stepbpf.c, separate collection; needs kernel BTF) | Step attribution: mint/inherit per-step process tags, drop at exit. Also maintains `map_task_nspid` (global tid → tgid as numbered in the daemon's pid namespace) for every new task. task_newtask fires for every task `copy_process` makes, io_uring and vhost workers included, which never reach sched_process_fork. A new step's fork event records its boundary; a step root that exits without exec'ing reports that at exit |
| `cw_step_exec` | tp_btf/sched_process_exec (stepbpf.c) | A step root's first exec: reports what the step runs, from up to 256 bytes of the new program's argument area, and which step it is, from up to 32 KB of its environment, where Runner.Worker names the step in `GITHUB_ACTION` (its YAML `id:`, or a generated name such as `__run_2`, shared by a composite's inner steps and an action's pre and post steps). Read there, before any of the step's code runs, the name is the runner's: the job's and step's `env:` and `$GITHUB_ENV` can't override it, and none of the step's code has yet run to rewrite it in memory. `pkg/steps` keeps nothing else of the environment, which holds the step's secrets. A root whose whole environment names no step is a runner helper (as the `hashFiles()` helper is); one cut before the name, or whose event was lost, is unknown. Neither grants anything: per-step policy treats both as unidentified. The name says which step the runner started the process for, not what code it runs: steps of one job share a user, the workspace and the runner's state between steps, so an earlier step can shape what a later one runs, and between steps that don't trust each other the boundary is the job. Exit records are a `step_child_event`, too small to carry what an older exec record left in the ring. The fork can't report either: a `/proc` read then races the exec, reading empty mid-exec or the worker's thread name before it. Any exec from a thread other than the leader moves the process's tag and namespace pid to the leader's tid, which that thread takes (de_thread) |
| `cw_step_iter` | iter/task (stepbpf.c) | Task walk run by `pkg/steps` at start and per container tag: seeds `map_task_nspid` for tasks that predate the attach and streams the process tree in global ids, so userspace never has to translate pids through `/proc` |
| `cw_cg_sock_new` | cgroup/sock_create (stepbpf.c) | Copies the creating thread's step tag onto each socket cookie |
| `cw_scope_fork` / `cw_scope_attach` / `cw_scope_rel` / `cw_scope_iter` | tp_btf/task_newtask, tp_btf/cgroup_attach_task, tp_btf/cgroup_release, iter/task (scopebpf.c, separate collection loaded only when the egress hook is limited to this job) | Record in `map_scope_cgroups` each cgroup a task of the daemon's pid namespace enters: created there by clone3's `CLONE_INTO_CGROUP`, or moved there. Delete it, marking it shared (`map_scope_shared`) so that the job's next entry does not record it again, when a task outside the namespace enters it the same way, and forget both when the cgroup is released. Leave the job's subtree, which the hook judges whole, alone. The walk lists our tasks' cgroups at startup and every 10s, outside the subtree, and `pkg/origin` records each that no task outside the namespace is in |
| `cw_cg_egress` | cgroup_skb/egress (originbpf.c, separate collection) | Flow-origin recorder and — in enforce mode — the primary egress verdict (issue #106). Runs in socket context, pre-NAT, inside the originating netns, so it can both attribute and enforce container traffic. Behavior is set by a runtime mode: observe (pass, record only), shadow (compute the verdict, report would-blocks, pass), enforce (drop denied traffic). Shares the rule maps with `cw_tc_egress` via `bpf/verdict.h` |

### Pid namespaces (issue #135)

The kernel numbers tasks globally; everything the daemon reads from `/proc`
— the `Runner.Worker` pid, its own pid, container leaders reported by
dockerd — is numbered in the daemon's pid namespace. On a GitHub-hosted VM
the two coincide. Inside a container (ARC runners are Kubernetes pods) they
do not, and before #135 the worker's `/proc` pid was compared against
`parent->tgid` in `cw_step_fork`, seeding wrote `/proc` tids as map keys, and
`map_sock_pid` handed userspace global tgids it could not resolve — every
event came out unattributed with an empty process name.

The rule now is: kernel-side identity is global everywhere; translation
happens at the boundary, in the kernel, through `map_task_nspid`.
`cw_step_iter` (scoped by the kernel to the opener's namespace) seeds it
and gives `pkg/steps` the process tree in global ids; `cw_step_fork` keeps it
current (a thread copies its process's entry, a process walks its upid
chain to the daemon's namespace, identified by the nsfs inode passed in as
`pidns_ino`); the cgroup hooks write the namespace tgid into `map_sock_pid`;
step events carry the namespace pid, for the reconciler's `/proc` read
when the kernel could not copy a step's arguments. Kernel floor is unchanged: the `iter/task` target, `bpf_seq_write` and
the `BPF_ITER_CREATE` command that opens an iterator instance all shipped in
5.8 (uapi `bpf.h` at v5.8 lists `BPF_ITER_CREATE`; v5.7 does not), like the
ring buffer.

## Audit Mode

Audit mode allows CargoWall to run in a log-only configuration — all traffic decisions are recorded but no packets are dropped.

**Activation:**
- CLI flag at startup
- Environment variable: `CARGOWALL_AUDIT_MODE=true`
- API policy configuration

**BPF behavior:**
- `map_audit_mode[0]` is set to `1` (audit) or `0` (enforce)
- In audit mode, `cw_tc_egress` returns `TC_ACT_OK` instead of `TC_ACT_SHOT` for would-be-blocked traffic
- Events are still emitted to the ring buffer with the same `allowed` field semantics

**DNS behavior:**
- Blocked DNS queries are logged but still forwarded to upstream
- Query filter returns the upstream response instead of `REFUSED`

**Audit log:**
- NDJSON format, one JSON object per line
- Each event includes `would_deny` (true in audit mode) and `blocked` (true in enforce mode) flags
- Event types: `connection_blocked`, `connection_allowed`, `connection_late_allowed`, `dns_query_late_allowed`, `protocol_blocked`, `dns_blocked`, `existing_connection`
- The two late-allow types carry the timestamp of the attempt they re-report, not of the reconciliation, and the summary drops the blocked rows they supersede (`reconcileLateAllowedBlocks`). Any other consumer must do the same, or it will double-count an attempt as both a denial and an allow

## Kubernetes Integration

```yaml
# Pod DNS Configuration
dnsPolicy: None
dnsConfig:
  nameservers: ["127.0.0.1"]  # Use CargoWall DNS proxy
  searches:
    - "default.svc.cluster.local"
    - "svc.cluster.local"
    - "cluster.local"
  options:
    - name: ndots
      value: "5"
```

The DNS proxy handles Kubernetes service discovery by:
1. Supporting search domains for short service names
2. Stripping common suffixes (`.default.svc.cluster.local`, `.svc.cluster.local`, `.cluster.local`) when checking rules
3. Allowing rules to match both short and FQDN formats
4. Upstream DNS is configurable (e.g., `10.96.0.10:53` for kube-dns)

## Docker Integration

- DNS proxy listens for container DNS on addresses cargowall adds to `lo` (`network.ContainerDNSIPv4`, `169.254.0.53`, and with IPv6 `ContainerDNSIPv6`, `fd97:d1fb:f215::53`), in addition to `127.0.0.1:53`, so containers can resolve through CargoWall: over UDP and TCP both or neither, and nothing below is pointed at a listener it does not hold (see "DNS redirect" under GitHub Actions Integration)
- `ConfigureDockerDNS(169.254.0.53)` writes `{"dns": ["169.254.0.53"]}` to `/etc/docker/daemon.json` (with backup), once that listener is known to be bound, for a local daemon the DNS redirect does not already cover (`dockerDNS.settleDaemon`). Where `--dns-redirect` is in place and whole (`dnsRedirect.coversContainers`: no container gap and no IPv6 gap), its prerouting DNAT already sends every container's DNS on `docker0` and `br-*` to the listener, whatever resolver the container names, as it does for a foreign or pending daemon, so daemon.json is left alone and the daemon is not restarted, with one Info saying so. Under `--container-egress=enforce` the cgroup hook judges a container's DNS in socket context, by the resolver it names, before that DNAT: a container naming one the policy does not allow (`--dns 8.8.8.8`) gets EPERM with or without the rewrite, while one left on the resolver Docker derives from the host (systemd-resolved's upstream, which startup allows as DNS infrastructure) resolves through the proxy. The restart cost startup up to a minute (`dockerRestartTimeout`) and stopped the containers already running, the job's `services:` among them. So the decision waits on the redirect's result, after `startDNSRedirect`, and the restore stays registered before it; with no rewrite it finds nothing to undo. Without a redirect, or with one that leaves a gap, daemon.json is the only thing pointing containers at the proxy and is rewritten and the daemon restarted as before. Either way, without a rewrite, `RecoverDockerDNS()` still undoes a rewrite a run that did not shut down cleanly left, which `ConfigureDockerDNS` otherwise does first, and the restart then applies the original
- Docker daemon requires a full restart (`systemctl restart docker`) for DNS changes — SIGHUP is not sufficient
- `RestoreDockerDNS()` restores the original daemon.json from backup on shutdown, and queues a restart (`systemctl restart --no-block docker`) for a daemon that may run a rewrite: one startup restarted onto it, or one a previous run left on its own. A reload would leave such a daemon handing its containers `nameserver invalid IP`. A daemon that never ran a rewrite is left alone. The restart is queued, not waited on, so no teardown (the second-signal one with its 15s bound included) waits on Docker, and, where the daemon is socket-activated (as Docker's and the distributions' packages set it up), a `docker` command meanwhile waits on `docker.socket`. Each restart first runs `systemctl reset-failed docker`: `docker.service` allows three starts a minute, and past that systemd leaves the daemon stopped
- With `--dns-redirect`, the redirect table's prerouting chain DNATs port 53 arriving on `docker0` or any `br-*` bridge to the container listener of its family the proxy holds, at priority dstnat − 1 so it runs ahead of Docker's own DNAT. That traffic is forwarded, not originated here, so the OUTPUT redirect never sees it: without these rules a container that names its own resolver (`--dns 8.8.8.8`, a hard-coded server, a daemon whose config cargowall cannot rewrite) resolves around the proxy. DNAT keeps the source, so the proxy still attributes by container IP.
- `pkg/podenv` probes the daemon behind the socket (its listener's mount namespace). The rewrite and restart run only for a daemon proven local. One in another container — the Docker-in-Docker sidecar of an ARC runner pod — reads its own daemon.json and no service manager here can restart it, and one the probe cannot identify is treated the same way: both are left alone, and the PREROUTING redirect alone covers their containers.
- A Docker still to come up: on some hosts (Blacksmith's) the socket accepts connections seconds before dockerd answers on it, and before it has made a bridge. The probe (`podenv.Dockerd.probeUp`) lists Docker's bridges in our netns (`docker0`, `br-` and 12 hex characters, `network.DockerBridge`), and asks a daemon behind a socket `GET /_ping` once, the one ping startup makes: within 2s where it has bridges to show for it, or they could not be listed, and within 300ms where it has none. A daemon with none may still be up (a default bridge renamed in daemon.json, `--bridge=none`, Podman's socket), and one that is up answers `/_ping` in milliseconds, while a socket that accepts and does not answer, as Blacksmith's does, costs startup only the 300ms. Asking starts nothing the tracker's connect would not. Bridges that could not be listed are unknown, not none. That sorts the host:
  - No Docker (no socket, no bridge): one Info line, and no tracker, pre-scan or warning.
  - Up (the daemon answered, bridges or not): as before; the pre-scan lists the networks before the hook's mode is raised, and daemon.json is rewritten for a local daemon.
  - Pending (a socket, and no answer in time): nothing waits for it. With no Docker bridge there is no bridge traffic yet. With its bridges up, containers may be on them already, since dockerd starts a restart-policy container before it serves the API, and there is no daemon to ask about them: each Docker bridge up at startup is carved from its own address before the hook's mode is raised, `docker0` alone when they could not be listed. The container DNS addresses and the redirect's DNAT on `docker0` and `br-*`, there from startup, cover bridges made later. The tracker starts at once (`containers.Start` no longer pings) and connects whenever the daemon answers, its events request held on the socket meanwhile, logging failures to reach it at Debug until its first session; that session carves every bridge network (`carveNetworks`), and the arrival is logged once, with what was carved and how long it took, timed from when startup began, before the probe's pings. Without a tracker (`--container-egress=off`) a watcher (`containers.WaitAnswer`) logs it. A daemon that never answers is said so at teardown: an Info with no bridge at startup, since no container of its can have run, and with its bridges up, or bridges that could not be listed, a Warn that any containers on them went untracked, an Info with container attribution off, where none was to be tracked. The summary has one neutral line for each, naming those bridges (`/tmp/cargowall-docker`).
  - Bridges with no socket, or bridges that could not be listed and no socket (another container's daemon whose socket is not shared): container attribution is off, with a warning; each Docker bridge up is still carved from its own address, `docker0` alone when they could not be listed.
  - Residual window: between a pending daemon coming up and the tracker's first session, a container could start before its bridge is carved. The tracker's request is already queued on the socket, so the window is the time the daemon takes to serve it.
  - daemon.json is left alone for a pending daemon, at startup and once it answers: the daemon may be reading it already, restarting it once it has answered would kill the job's `services:` containers, and the redirect's DNAT sends its containers' DNS to `169.254.0.53` and `fd97:d1fb:f215::53` without either. Without `--dns-redirect`, daemon.json as the daemon read it decides, and the startup and arrival lines say which: already pointed at `169.254.0.53` by a previous run's rewrite left in it, around the proxy (a Warn), not known when it cannot be read (a Warn), or around the proxy for a daemon whose daemon.json is not ours.
  - The tracker and the carve-outs it makes are best-effort, as for an up daemon, and container DNS was settled at startup. The one posture decided once it answers is the cgroup hook's scope over its containers, where that scope reads the daemon (see A scope decided once Docker answers).
- The same probe, with the pid namespace, decides what the cgroup egress hook (`--container-egress`) may judge. Outside the host pid namespace, where `/sys/fs/cgroup` is a tree other workloads share, it is the root of that tree, so the hook judges only this job's sockets. That tree is the node's in the host cgroup namespace (a privileged pod, such as an ARC runner). It is also a nested node's (kind, minikube's docker driver) in a private cgroup namespace rooted above our cgroup, whose privileged pods share the node container's namespace: in Lima, the hook there judged a neighbour pod's traffic, and blocked it under enforce, until such a namespace stopped counting as our own. A private cgroup namespace counts as our container's own only where our cgroup is its root (`/`). In the shared tree `/sys/fs/cgroup` is the node root, so the hook judges only this job's sockets and passes any other without a verdict or a record; TC on the pod's interface still polices whatever leaves through it. This job's sockets are those under the job's subtree, and those in a cgroup a task in cargowall's pid namespace has entered outside it. The subtree is our pod's cgroup, the pod level of kubelet's tree in `/proc/self/cgroup`, or outside Kubernetes our own container's cgroup. With `shareProcessNamespace`, that namespace holds the runner, the dind daemon and every container the daemon starts, and no other pod's tasks; the daemon's containers live at the node-root `/docker/<id>`, outside the pod's cgroup.
  - Why the cgroup: every socket the job gives rise to lives in a cgroup one of its tasks entered. That covers sockets made from any thread (an io_uring worker's included), sockets the kernel makes for the job (an MPTCP subflow takes its parent's cgroup, an SMC connection's TCP socket is made in the caller's context), which never pass `cgroup/sock_create`, and sockets that predate cargowall in a cgroup a task of ours is still in. Stamping sockets at `cgroup/sock_create` missed the kernel-made ones, io_uring's, and any whose stamp an LRU evicted.
  - Why the pod's cgroup as well: every container in the pod is the job's, whichever pid namespace it shares and whoever started it, and the pid namespace alone misses two kinds. One is a container that does not share it: a sidecar in a pod without `shareProcessNamespace`, or the workload beside the SaaS sidecar. The other is one the node's runtime starts into it after cargowall has started, such as a restarted dind sidecar or a `kubectl debug` container: runc moves its first stage, still outside our pid namespace, into the container's cgroup, and the stages that enter the namespace inherit that cgroup, so no task of ours ever enters it. The hook checks the pod's cgroup as an ancestor (`bpf_skb_ancestor_cgroup_id`) rather than recording what is under it, so a container made later needs no event.
  - Why our own container's cgroup outside Kubernetes: recorded, it would leave the scope at the first `docker exec` or health check into the container, since runc 1.4 makes the exec's first stage, outside our pid namespace, in the container's cgroup with clone3. As the subtree it is judged whatever enters it, and it holds our container's tasks alone. A process in the root cgroup outside the host pid namespace has no such cgroup, and is refused.
  - Nothing in the subtree is recorded or taken out: the programs check a cgroup's own and its parents' ids against it (`in_subtree`) and the walk skips it, so the map holds only cgroups outside it, dind's containers among them. The hook checks the subtree by its level (`bpf_skb_ancestor_cgroup_id`), which is the kernel's, not the path's depth: in a nested node's namespace the two differ. The walk writes each cgroup's level beside its id, and the subtree's level is our own cgroup's less how far below the subtree we are, so the hook's constants are set from the first walk.
  - What counts as entering: a task of ours moving into a cgroup (`cw_scope_attach`, the move's destination, which is where the live threads went when the leader has already exited), or being created in one by clone3's `CLONE_INTO_CGROUP` (`cw_scope_fork`, on `task_newtask`). The fork is judged by the flag, not by comparing the child's cgroup with its parent's: the fork tracepoints fire after the fork lets go of the lock that keeps the parent from moving, and a parent moved in that instant made an inherited cgroup look entered, within a second of trying in Lima. A cgroup a task merely inherits is not recorded: a runtime that runs a process in a container (`runc exec`, `kubectl exec`) creates it in the container's pid namespace while it is still in the runtime's own cgroup, and recording that would judge every socket of containerd, image pulls for every pod included. Membership is read from the task's own pid chain. The root cgroup is never recorded, since it holds the kernel's and the node's own sockets; a task of ours entering it, or found in it by the walk, is counted once a process and logged, as the walk logs what it finds, at most once in five minutes.
  - What takes a cgroup out again: a task outside our pid namespace entering it the same two ways. It is no longer the job's alone, and judging it would judge that task. That covers a node service systemd restarts into the cgroup a job of ours was left in (a unit with `KillMode=process` keeps its cgroup while a leftover process lives): with only our task in it at startup, the walk records it, and under enforce Lima then blocked the restarted service until the restart took it out. Each such exit is counted and logged, since the job's own tasks there then pass. A cgroup taken out is marked shared (`map_scope_shared`), by `scope_leave` and by the walk alike, and a task of ours entering it again does not record it while the mark stands: without it, an exec or healthcheck entering every few seconds re-recorded a cgroup the walk had just taken out, and kept the other task judged for most of every tick. The walk marks a cgroup it finds shared only where the scope held it or a task of ours is in it, as `scope_leave` marks only what the scope holds. A held cgroup's mark stays while a task outside is in it, so a task of ours entering again (an exec, a healthcheck) is not recorded beside it; such marks are only of cgroups this job entered. A held mark the walk clears is put back held should its look after clearing find a task outside, whether or not the scope holds the cgroup by then. A mark the walk made of a cgroup the scope never held, with a task of ours beside the outsiders (a runtime's exec stage in its own service), is valued apart and forgotten once no task of ours is left, since it would otherwise never clear; a task of ours entering it later is judged with it until a walk takes it out, as for any cgroup another task is already in. The walk clears the mark once no task outside our pid namespace is in the cgroup, recording it where a task of ours is (one entered since the listing too, whose entry the mark had kept out), and looks again after clearing it, marking it again should one have entered meanwhile, since `scope_leave` marks only cgroups the scope holds, or should that look fail to read it (logged), and recording it should a task of ours alone have entered while the mark kept it out; release forgets it. A mark the map cannot take is counted, in the kernel, and logged by the walk; the map holds 4,096, since only cgroups a task of ours met another in are marked. A task outside entering a cgroup the scope does not hold marks nothing, so that costs one lookup; should a task of ours then enter it, the walk finds it shared within a tick and marks it.
  - The walk, at startup and again every 10s: the programs see entries as they happen, and the walk checks the scope against what is there. It records each cgroup that holds a task of ours and no other, and takes out each that holds another too, so a cgroup taken out while another task passed through comes back once it leaves, a race between the two entering at once is settled, and a cgroup a task of ours entered with another already inside leaves within one tick. That includes one our task has left by then: each walk also checks every recorded cgroup its listing did not reach, read from the map in batches, bucket by bucket, which a delete meanwhile does not restart; a read cut short is logged, while what it did read is still checked. The walk opens each cgroup by its id with `open_by_handle_at` on the cgroup2 mount, since kernfs gives a cgroup a file handle that is its 64-bit id, the one the programs read: no path is needed to find one, a cgroup outside our cgroup namespace's root opens too (the kernel then names no path for it in our mount), and a removed one's handle is stale (`ESTALE`) though the cgroup is still dying, which needs nothing, since no task can enter it again and its release takes it out: the walk stops opening it until then, as it does one whose read finds it gone. A cgroup is logged when it is found shared, not on every walk (and not at all when it was never in the scope and no task of ours is left in it, as a runtime's exec stage listed in the runtime's cgroup), and so is a process of ours the walk finds in the root cgroup, or in a cgroup outside our cgroup namespace's root, where the hook never sees its sockets; an entry a tracepoint made for such a cgroup is taken out, since it would only hold a place in the map. Only the startup walk must list cargowall's own cgroup, and open it by its id: the scope fails without `CAP_DAC_READ_SEARCH`, or under a seccomp profile that refuses `open_by_handle_at`, as Docker's default does for a container without that capability, and every shape the scope serves is privileged. Later walks reconcile what they list, and a cgroup one cannot read is logged and passed over while the rest are reconciled. A walk stops between cgroups once cargowall is closing, so shutdown waits out one cgroup, not the walk. What a walk logs of a cgroup or a process (shared, unrecorded, unreadable, in the root or outside the namespace's root) is logged at most once in five minutes, whether it persists or comes and goes, as a runtime's periodic exec stage does, and what was logged longer ago is forgotten; a cgroup outside our cgroup namespace's root is named `/..`, with its id, since no path of ours reaches it. A cgroup already in the scope before the walk's look needs no second one: the tracepoints have seen every entry into it since.
  - Tasks that predate the tracepoints: the startup walk (`cw_scope_iter`) lists each process of ours, as its cgroup id and its process id in our namespace: once in its leader's cgroup, where an exited leader stays while its process lives, and once more for each thread in another (a threaded cgroup). It leaves out tasks in the subtree, which the hook judges anyway, by the programs' own test (`in_subtree`), except cargowall itself, whose record gives the subtree's level. `pkg/origin` opens each cgroup listed by its id, leaves out by path any under the pod's cgroup that the kernel's test, which looks at most 31 levels down, let through, and records each remaining one that holds a task of ours and none outside our pid namespace, as its `cgroup.threads` shows: read from our namespace, it numbers a task outside it as 0. A task's cgroup alone does not show it entered it. A job left running by a shell someone `nsenter`ed into our namespace from a node service is still in the service's cgroup, adopted by our init, and recording that judged the service: under enforce, Lima blocked a node process there. A cgroup left out is logged as a warning. A cgroup the walk finds shared is also taken out, should a tracepoint have recorded it meanwhile. The tracepoints and the walk both write the scope and its marks, and a task entering between the walk's read and its write meets the state before the write. Two writes can lose such an entry: recording a cgroup, which a task outside the namespace entering just before found unrecorded and so left unmarked, and clearing its mark, which a task of ours entering just before found up and so was not recorded for. Each is followed by one more read of the cgroup's `cgroup.threads` (`settle`, which recording and clearing a mark always run, recording again and looking again at most three times in all, past which a cgroup tasks keep entering is marked and left out), marking and taking out the cgroup should a task outside be in it, recording it should a task of ours alone be; marking and taking out judge no task outside and need none. A cgroup that second read finds removed may have been released before the entry was made, and release is all that takes an entry out, so the walk takes out the entry it made: a socket of ours that outlives the cgroup then passes, as it would had the walk come a moment later. One the second read cannot read is taken out and marked, as one found shared is, which judges no task outside, and is logged; a walk that reads it records it again. So is a recorded cgroup any pass of the walk cannot open or read, unless the fault is the walk's own (out of descriptors or memory, or interrupted past its retries): that says nothing of the cgroup, which is left as it was, and is logged as the walk's. After a write the look is read again, three times 20 ms apart, before such a fault undoes the write: undoing it judges no task outside, but leaves a task of ours that entered relying on the write unjudged until a walk can read the cgroup. A cgroup removed during the walk is skipped (its handle is stale, its files are gone, or read `ENODEV` once opened), one the map cannot take is logged as the kernel's are counted, and a startup walk that does not list cargowall's own cgroup fails the scope: it would have recorded none of the job's.
  - The recording is its own collection (`bpf/scopebpf.c`), owned by `pkg/origin` (`cgroupScope`): loaded, with a first look over the tasks for cargowall's own cgroup and the subtree's level, before the hook is verified with its map and that level; its tracepoints attached and the tasks walked once the hook has verified, before the hook attaches; closed after it detaches, and never part of the step tracker, so a failure in it costs the scoped hook and nothing else. The map is a hash of up to 65,536 cgroups, allocated as it fills (about 1 MB of buckets up front, then an entry of some 64 bytes a cgroup), which nothing evicts. An entry is deleted when its cgroup is released (`cw_scope_rel`, default hierarchy only, since a v1 cgroup's id can repeat a v2 one's), which is after the cgroup's last task and last socket are gone; cgroup ids are never reused, so no packet can carry it again. Deleting at removal instead would leave a socket that outlives its cgroup's tasks unjudged, which a job can arrange: make it in a container, hand the descriptor out, remove the container. Release can come long after removal, though: a removed cgroup whose memory is still charged (page cache written to a volume, say) stays dying until that memory is reclaimed, and in Lima all 300 of 300 such dind containers were still dying a minute later. Hence the size. A cgroup that finds the map full is counted, other failures to record or take one out are counted apart, and so is a release whose delete fails, which leaves its entry in for good, and the counters, which count entries rather than cgroups, are checked every 10s and logged as warnings when they grow.
  - The posture is lost (fatal under enforce, recorded under observe, docker tracking runs without the hook) when that cannot cover the job or would cover more:
    - `/sys/fs/cgroup` is not shown to be the tree `/proc/self/cgroup` describes, by finding our own pid in `/sys/fs/cgroup<path>/cgroup.procs` (in a threaded cgroup, which has no process list, our main thread in its `cgroup.threads`). The cgroup namespace alone does not prove it: the host's cgroupfs bound into a container with a private cgroup namespace reads `/` there while the mount is the machine's root.
    - A daemon whose pid is outside our namespace, whose containers' tasks, and so their cgroups, the scope never reaches; and so too one whose runtime is: its containers' tasks are children of the containerd it is connected to, which for a daemon of ours given the machine's containerd (its socket bound in) is the machine's, at the other end of a connection no process we see holds. That includes a privileged container outside Kubernetes in the host cgroup namespace and a pid namespace of its own, with the host's docker socket mounted: before the scope the hook judged the whole machine there.
    - A hook attached below the machine's root (in a private cgroup namespace) or scoped, on a kernel that shares a socket's cgroup with its v1 data. There a v1 `net_cls` or `net_prio` hierarchy in use anywhere on the machine turns socket cgroup data off, and every socket made after that reads as the root cgroup: a program attached below the root never sees it, and the scope never records the root. The fix (8520e224f547, in 5.15) gave `struct sock_cgroup_data` a `cgroup` member of its own, and the stable kernels that took it have that member too (5.10.270 does), which their release cannot show, so podenv reads the struct from the kernel's BTF; without BTF, 5.15 or later is taken to have it. Nothing reads it with the hook off, or on a runner VM, in the host cgroup and pid namespaces, so it is not probed there. At the machine's root and unscoped, the hook judges every socket whatever its cgroup reads as.
    - Scoped in a pid namespace whose init, pid 1, is outside the job's subtree, read from `/proc/1/cgroup`: a pod's namespace has its init under the pod's cgroup (the pause container, or our container's init), and our container's does outside Kubernetes. One whose init is elsewhere is a node's or a machine's that only reads as private from below. A hostPID pod on a nested node (kind, k3d) is in the node container's pid namespace, beside kubelet, the runtime and every pod's tasks, which would all count as the job's: in Lima, the scope recorded a neighbour pod's cgroup there and under enforce dropped its traffic. Outside Kubernetes this also refuses a container sharing another container's pid namespace (`--pid container:<dind>`), whose init is not ours.
    - Scoped in a Kubernetes pod whose cgroup path names no pod (`pod<uid>`, as either cgroup driver writes it): the pod's other containers would go unjudged. A pod is told by kubelet's tree in its path (below), or by its `/etc/hosts`, which kubelet writes into every container of a pod, on its network or the node's, starting `# Kubernetes-managed hosts file`: the one sign a kubelet with `cgroupsPerQOS=false`, which makes no pod cgroups, leaves. Without a pod cgroup in the path that sign refuses, here and in the host pid namespace. A hosts file that cannot be read refuses where the hook would be scoped; in the host pid namespace only a sign counts, by the premise below that nothing marks a machine single-tenant. Scoped outside Kubernetes in the root cgroup: there is no cgroup of the job's own.
    - A pod in the host cgroup and pid namespaces (hostPID), where every task on the node is visible and the hook would judge every pod. kubelet's tree is matched by a whole path segment anywhere in the path: `kubepods`, `kubepods.slice`, or the systemd driver's `<root>-kubepods.slice` under a custom cgroup root, so a unit merely named for it (`ci-kubepods-builder.service` on a VM) is not.
    - A private cgroup namespace, whatever our path in it, beside a daemon that is not ours (another container's, or the host's own), unidentified or out of sight, which may keep its containers outside the namespace's root. The hook attaches at that root and sees nothing above it, which no scope can widen. A daemon is accepted only where the tree it makes its containers' cgroups in is under the root as our namespace reads it, and another container's daemon only where its own cgroup is too: neither starts with `/..`. The daemon is asked its cgroup driver (`GET /info`), and the tree is read as its runtime sees the machine: containerd, whose shims run runc, which makes the cgroups in its cgroup mount or asks the systemd its environment's bus leads to. containerd is found as dockerd uses it, by its connections, not predicted from its flags, its daemon.json and the sockets there now: unix_diag, asked in dockerd's network namespace, gives the socket at the other end of each connection dockerd made (an unbound stream socket of its, still open at the other end; one it accepted carries its listener's address), and the process holding that socket, found by inode among every process's descriptors, is the server it reached. The one named containerd is the runtime. A connection whose other end no process we see holds may be to a containerd outside our pid namespace, and refuses, as do two containerds; it is looked at again 100 ms later first, by when one whose holder was exiting is closed and a descriptor that was in flight between processes has landed. A daemon connected to none must run one itself: a dockerd without a containerd binary embeds one (`docker:29-dind` does, and its only connections are to its shims), serves the address it names in `GET /info` itself, and is its own runtime. One that names an address another process serves, or a relative one, or whose `/info` goes unanswered, refuses, and so does a dockerd that names none: before API 1.46, which names it, a dockerd always reached a separate one. A daemon of another name that names none runs its containers itself (a podman service), and its own view is taken. Under `cgroupfs` the tree is its own cgroup v2 mount at `/sys/fs/cgroup`, whose root the kernel gives in mountinfo relative to the reader's cgroup namespace. Under `systemd` it is the mount of the systemd it reaches, found as the peer of the first of its D-Bus client's sockets that takes a connection, resolved inside the daemon's root (`openat2` with `RESOLVE_IN_ROOT`, the socket itself opened there to its last component and connected through its descriptor, so a symlink at the socket's own name is followed in that root too): the system bus (each socket path `DBUS_SYSTEM_BUS_ADDRESS` lists, separated by `;`, its `%XX` escapes undone, in turn, else `/var/run/dbus/system_bus_socket`; an environment that cannot be read refuses), then `/run/systemd/private`; an address the client would reach that is not a socket path (an abstract socket, tcp) cannot be followed, and refuses. A daemon that does not answer `/info` in time, as a busy one may not, is judged by both drivers' trees: its own mount, and that of any systemd that answers at those sockets, both of which must then be under the root. A bus daemon there, or systemd where it holds the bus's socket, is of that systemd's machine; one outside our pid namespace, such as the host's over a bus bound in, is refused. The tree decides, not the daemon's cgroup namespace: a daemon in a namespace of its own below our root makes its containers under it, and one given the host's cgroupfs, or the host's systemd, makes them above it, whatever its namespace. In Lima a stand-in daemon `nsenter`ed into the host's cgroup namespace from a cgroup under our root, with cgroupfs mounted afresh, had the hook attached beside it under enforce, and is now refused. ARC on kind, with a dind sidecar in the node's namespace, stays in, and in Lima the hook judged that sidecar's containers. Our path then decides only how much is judged: all of it where our cgroup is the root, or where no task outside our pid namespace is anywhere in the tree, which is then our container's alone below whose root it moved its own tasks (docker:dind's entrypoint moves them to `/init` to make room for nested cgroups; systemd as a container's init sits in `/init.scope`); only the job's where the root is above us and others share it. A nested node always has tasks outside a pod's pid namespace in its tree, its kubelet's and runtime's, and a path in kubelet's tree is never judged whole. The tree is looked over once, at startup: a task outside our namespace there at that moment (a runtime's exec stage) only narrows the scope to the job's.
    - A docker CLI set to use a daemon other than the probed socket, wherever the daemon decides coverage: the job's containers belong to a daemon nothing identified. The daemon is resolved as the CLI resolves it: `DOCKER_HOST`; else the context `DOCKER_CONTEXT` names, else the docker config's `currentContext` (in `DOCKER_CONFIG`, or `~/.docker` of `HOME` or, without it, the user's passwd entry; an empty config is none, and one the CLI cannot parse it ignores, as here), through the endpoint stored for that context; a context that cannot be read is unidentified, as it is an error to the CLI. Its files are read as root at paths the job's environment picks, so each is opened without waiting and read only if it is a regular file: a FIFO there refuses rather than holds startup. An empty `unix://` is the default socket, as the CLI parses it. Two spellings of one socket (`/var/run` is a symlink to `/run`) are the same daemon; they are compared with their directories' symlinks resolved, so they match before the daemon has made its socket.
    - An unidentified fact wherever it decides who the hook judges: the cgroup namespace, path and mount always, the pid namespace in the host cgroup namespace, and the daemon wherever its containers could escape the hook. A socket with nothing listening on it is unidentified, not absent: its daemon is still starting, or gone. Anything else at the socket's path refuses a connection too, but is absent: a directory a bind mount left where no socket existed holds no daemon. An unknown that cannot change who the hook judges is not read: on a runner VM the hook judges the whole machine whatever the daemon is, and in a private cgroup namespace the proven cgroup subtree bounds it whatever the pid namespace is.
- Premises of that table, accepted rather than proven:
  - A process in the host cgroup and pid namespaces outside kubelet's tree is taken to be the machine's own firewall, as on a runner VM, since nothing positively marks a machine single-tenant.
  - The socket's listener, which `SO_PEERCRED` gives, decides by its mount namespace whether the daemon's config is ours: the daemon itself, or for a socket-activated dockerd the systemd that made its listener, whose unit may give dockerd a mount namespace of its own (`PrivateTmp`) over the same config. That is all the daemon.json rewrite reads. Where the scope reads the daemon's runtime (scoped, or in a private cgroup namespace, and past the refusals that need nothing of the daemon's: the attach point, the docker CLI's daemon, the kernel's socket cgroups, all probed first), the probe also finds whoever serves the socket, once the daemon has answered the one ping startup makes: the process holding the connection it accepted from the probe, found by inode (unix_diag gives the probe's connection's peer) once it has answered `GET /_ping`. A daemon that has not answered is asked nothing more, so startup never waits on it (`podenv.Shape.probeDaemon`): `HookScopeOrPending` gives the scope every other rule gives and defers the daemon's rules until it answers, when `Recheck` probes it again. Where the server cannot be shown (a kernel without unix_diag, `CONFIG_UNIX_DIAG`; one that closes the connection once it answers; a connection held by two processes), its runtime is not looked for, and the hook refuses. One that hands each connection to a child is taken to be that child, whose runtime a later probe may find gone, which refuses. A proxy in our own container forwarding to a remote daemon reads as local. It runs once, so a daemon that has not yet made its socket reads as absent. Scoped, that daemon's containers are judged anyway when it shares our pid namespace, since their cgroups are recorded as their tasks enter them, and are missed when it does not.
  - Scoped, a cgroup one of our tasks has entered is taken to hold only this pod's tasks, as a container runtime arranges by giving each container a cgroup of its own. The walk checks this every 10s, and a cgroup leaves the scope at once when a process outside our pid namespace enters it, so what is taken on trust, for up to one tick, is a process outside our namespace that was already in a cgroup when a task of ours entered it.
  - A privileged job is not defended against: it can move its tasks into a node service's cgroup, which the scope then judges until the next walk, as it can detach cargowall's programs or stop cargowall outright. The scope keeps the ordinary run of a job, its containers and the node's own work apart; what a privileged job does to the node on purpose is beyond it.
  - Every cgroup under the pod's is taken to be the pod's, as kubelet arranges.
  - Outside Kubernetes there is no pod to name: the job is our container and what our pid namespace starts. Our cgroup, judged whole whoever enters it, must hold only our pid namespace's tasks at startup, below it included, looked at twice 100 ms apart so a runtime's exec stage passing through does not count: a pid namespace made in a systemd service or a session (`unshare -pf`) is beside the service's or the session's other tasks, which the subtree would judge, and refuses. The hook rides step attribution, so the job's `Runner.Worker` is in our pid namespace (without it the posture loss is recorded), and the job's containers come from a daemon that either shares our pid namespace, and is recorded as they start, or does not, and refuses (hidden, or `DOCKER_HOST` elsewhere). A container beside us in our network namespace but another pid namespace that the job did not start (a compose service sharing it) is not judged by the hook and meets only TC on the shared interface. Before the scope the hook judged it only by judging every socket on the machine.
- Limits of the pid-namespace scope:
  - A dind sidecar that shares neither our pid namespace nor its socket with us is invisible from inside the pod: the probe finds no daemon, and its containers live at the node-root `/docker/<id>`, outside both the pod's cgroup and our pid namespace. Their traffic meets only TC on the pod's interface. With its socket mounted the probe sees it as hidden and the hook is refused; with `shareProcessNamespace` its containers are ours.
  - A socket outside our pod's cgroup, in a cgroup none of our tasks has entered, passes the hook and meets only TC's IP verdict, without the L7 checks (TLS SNI, HTTP Host, QUIC), which run only in this hook: a socket handed to us from another pod; one that predates cargowall in a cgroup no task of ours is still in at startup (its creator moved away, or exited leaving the descriptor with a task elsewhere); one in a cgroup the full map could not hold; those of a task of ours in the root cgroup; and those of a task of ours the walk found in a cgroup shared with a task outside our pid namespace. A kernel thread attached to a cgroup on a task's behalf is outside every pid namespace but the host's, so its cgroup reads as shared and leaves the scope while the thread is there: vhost's were before 6.4, and KVM's NX-huge-page recovery worker is on most kernels before 6.13, so a VM run in a dind container (`--device /dev/kvm`: an Android emulator, QEMU) takes that container out for as long as it runs. A VM in the job's own pod, or own container outside Kubernetes, is in the subtree, which nothing takes out. Telling the thread apart would take reading the cgroup's members from the host's pid namespace, where cargowall is not.
  - A move is recorded just after it commits, so a packet sent from the new cgroup in that instant passes; the next one is judged.
  - Sockets keep the cgroup they were made in, and the scope reads who is in a cgroup, not whose sockets carry it. A socket a task outside our pid namespace made in a cgroup and kept when it moved out is judged once the cgroup is recorded, by a task of ours entering it or by the walk finding only ours there. A process outside rarely leaves a cgroup with its sockets open (a service restarted into a job's leftover cgroup exits with its own); telling them apart would take a walk of every socket on the machine, which carry their cgroup but not their maker.
  - A container runtime the job reaches without the docker socket or the docker CLI's daemon, such as `nerdctl`, `ctr` or `crictl` on a node containerd socket mounted into the pod, is not examined: a container it starts from outside our pid namespace is never recorded, and meets only TC. Probing every runtime's socket would be an open-ended list; a job given a node's runtime socket is a privileged job, which the scope does not defend against.
  - A socket the kernel makes from a workqueue on the job's behalf, such as an NFS, CIFS or rbd mount's transport, carries the worker's cgroup, the root, and passes the scoped hook: it meets only TC, without container identity. Unscoped, at a runner VM's root, the hook judges it.
  - Before 5.12 an MPTCP subflow the kernel adds to a connection later, from its path manager's worker, is not given the connection's cgroup and reads as the root cgroup; the first subflow is made in the caller's context and is judged. The path manager adds none with its default limits, and raising them takes `CAP_NET_ADMIN` in the job's network namespace, a privilege that can also move a task into the root cgroup.
  - Work in other pods is beyond every layer of a cargowall in this pod: its tasks are outside our pid namespace and its traffic never crosses our interface. In ARC's Kubernetes container mode, the runner starts job, service and container-action containers as separate pods. This is not new with the scope (TC never saw other pods, and before the scope the hook was refused here because it would have judged the whole node), but no posture loss records it.
  - The docker CLI's daemon is read once, from the job's environment and the docker config it names, so a step that later points docker at another daemon (by `DOCKER_HOST`, `docker context use`, or a command's `--context` or `-H`) is not seen. Under sudo (`SUDO_UID` set) the job's environment is the one sudo was given, read from the nearest process named sudo (or `sudo-rs`, run by its own name) above cargowall, through any shell between: a plain `sudo` strips `DOCKER_HOST` and hands cargowall root's `HOME`. A variable set twice there reads as its first value, as getenv reads it, and without `HOME` the config is the job user's, from `SUDO_UID`'s passwd entry. The walk does not go past the runner's `Runner.Worker`. A worker that carries our `SUDO_UID` and `SUDO_COMMAND` itself was started under a sudo above it, the runner's (`sudo ./run.sh`), whose variables every job inherits, and the job's environment is then cargowall's own. A worker without them means a sudo between gave us ours and has gone from the chain, having exec'd us in its own place, so cargowall's environment is the one it scrubbed, and the daemon is unidentified; the command tells such a sudo from the runner's even when one user ran both, which the uid cannot. Under the action it would reach cargowall anyway, since `sudo --preserve-env` names every variable in it. Under sudo with no sudo above it to read (started with `setsid`, or in the background of a shell that has since exited, so init adopted it), cargowall's own environment says nothing of the job's, and the daemon is unidentified. That daemon's containers are judged only where they fall inside the scope anyway: in our pod's cgroup, in our pid namespace, or in our cgroup subtree. A `unix://` address naming a socket other than `/var/run/docker.sock` is refused rather than probed, since container tracking also reads that fixed path.
  - Cost, all only in the scoped shape, which `--github-action` turns on for every ARC job (as observe): each runner pod attaches its own `cw_cg_egress` at the node root, so every egress packet on the node runs one per pod; a packet outside a pod's scope leaves after the mark check, one hash lookup and the pod check (about 8 ns in Lima's arm64 VM, against 31 ns judged), and each counts against the kernel's 64 programs per cgroup and attach type. `cw_scope_attach` turns on `cgroup_attach_task`'s path formatting, under a global lock with interrupts off, for every cgroup move on the node (about 0.45 µs added to a 3.6 µs move in Lima), and `cw_scope_rel` the same for every cgroup the node frees, in the kernel's release worker. Every 10s the walk passes over our pid namespace's tasks once, and opens and reads each cgroup it lists or the scope holds, one `open_by_handle_at` and one `cgroup.threads` read each. An fexit program on `cgroup_attach_task` would not format the path, but it sees only calls the compiler left out of line, and the `cgroup.procs` write that moves a task calls it from the same file, where nothing stops the compiler inlining it; the tracepoint fires wherever the move is made. Attaching lower would miss dind's containers, which live at the node-root `/docker/<id>`, and attaching at each recorded cgroup from userspace would leave a container's first packets unjudged until the attach landed.
  - The connect/sendmsg pid trackers still record every socket on the node into `map_sock_pid`, and other pods' sockets can evict our entries there.

### Container Attribution (issue #106, phase 3a — audit-only)

Bridge-networked container packets cross a netns and NAT before `cw_tc_egress`
sees them, so the socket-cookie join yields nothing there (pid 0, ordinal 0).
Phase 3a closes the attribution gap without touching enforcement:

- `pkg/containers` subscribes to Docker events over `/var/run/docker.sock`
  (stdlib HTTP client, no docker dependency), resolves each container/exec
  workload's host PID, confirms identity via `/proc/<pid>/cgroup`, and tags
  the process subtree with the step ordinal active at the event's `timeNano`
  (`steps.Tracker.OrdinalAt` / `TagContainerProcess`). From there the
  existing `cw_cg_sock_new` hook tags container sockets and kernel fork
  inheritance covers descendants.
- `pkg/origin` owns the `cw_cg_egress` observer: pre-NAT flow-origin
  records (socket cookie, cgroup id, container source IP) resolved against
  the pid/step maps at read time and kept in a bounded join store. TC events
  arriving with no socket identity are enriched from it (`Enrich`), keyed on
  what MASQUERADE preserves (dst tuple, usually the source port). Only the
  record's socket-tag ordinal is ever copied — never "current step" — so
  traffic from the start→tag window lands in the container tier, not a step.
- Container DNS: queries arriving on the container listeners are attributed by
  container IP (`SetContainerLookup`); the host-netns sockdiag path is never
  consulted for them. **Known approximation:** the DNS path attributes a
  whole container to its *effective* ordinal — birth step, overwritten by
  each later `docker exec` (last-writer-wins) — because a DNS query carries
  only the client IP, not a socket tag. TC enrichment does not share this
  limit (it reads each socket's own tag from the origin record). No phase
  may treat DNS-path ordinals as per-socket causal attribution or as an
  enforcement input — the decided split lives in "DNS and per-step policy"
  below, next to the phase-3b invariants it interacts with.
- Unattributable container traffic gets its own summary tier ("Container
  traffic (unattributed…)"), checked before every looser bucket.
- Scope boundaries: docker-in-docker attribution stops at the outer
  container; `--privileged` containers are flagged in the audit stream.

### Egress enforcement hooks (issue #106, phase 3b)

Phase 3b makes the root-cgroup hook the *primary* egress verdict, with TC
egress kept attached as a fail-closed backstop. Both hooks compute the same
decision from the same maps: `bpf/verdict.h` owns the rule/config maps and
the `verdict_allowed_v4`/`_v6` helpers, and both collections include it —
a divergence between the primary hook and its backstop would be a security
bug, so the decision exists once and `TestVerdictParityWithTcEgress` proves
the two programs agree. `pkg/origin` wires the origin collection to the
tcbpf collection's map fds with `MapReplacements`, so there is one set of
kernel maps. (This deliberately reverses phase 3a's standalone-collection
isolation, whose purpose was to keep a verifier failure from touching
enforcement; the blast radius is now bounded by the mode gate and the TC
backstop instead.)

**Mode ladder** (`map_origin_config`, set by userspace, never at attach):

| Mode | Behavior | How it's selected |
|------|----------|-------------------|
| observe | Phase-3a behavior: always pass, record flow origins | not selectable — the inert posture the hook attaches in |
| shadow | Compute the verdict, emit `cgroup_would_block`, still pass | `--container-egress=observe` |
| enforce | Drop denied traffic here; a drop reports as `connection_blocked` | `--container-egress=enforce` |

Shadow is the default because this hook adjudicates surfaces TC never saw;
it measures that blast radius in production before anyone relies on
enforcement. Audit mode (`map_audit_mode`) still overrides everything — it
never drops, at either hook.

**Ordering.** The program is attached early (the join store needs it) but is
inert in observe until `enableMode` runs *after* the allowlist, auto-allows,
and existing-connection gating are programmed — the same
attach-before-program guard that makes TC attach last.

**What TC still enforces.** Traffic with no local socket in our cgroup root:
`AF_PACKET`/raw sends, non-IP frames, genuinely forwarded packets, TCP
minisockets.

**When the hook cannot come up.** Losing the hook (load or attach failure,
no step attribution, a failed raise) means different things per rung. Under
`--container-egress=observe` the hook is measurement: the loss warns, the run
continues with TC enforcing as always, and the job summary lists the posture
as not applied — an observe run that never ran reads exactly like a clean
one otherwise. Under `--container-egress=enforce` and an enforcing policy the
loss fails startup: TC would still police post-NAT traffic, but not the
pre-NAT, loopback, and bridge egress the operator asked to have enforced,
and reporting that after the job ran is the fail-open direction. Under an
auditing policy (`mode: audit`, or `--api-failure-mode=audit`'s fallback)
the hook drops nothing even at enforce, so its loss costs only measurement
and warns like observe's. `--tls-sni` follows the same rule for its enforce
rungs, and the DNS redirect and the sudo lockdown for an enforcing policy
(see GitHub Actions Integration). Under `--api-failure-mode=fail` lockdown
none of these losses fails startup: the job has already failed, and
lockdown stays up deny-all on purpose, where exiting would take TC's
deny-all down with it. The loss is logged as an error and recorded instead.
The policy lives in one place, `postureLedger` (`cmd/postures.go`).

A fatal loss is a refusal, and says so twice: the failure sentinel names
its posture on a line of its own, `refused=<posture>`, between the pid stamp
and the reason, and `cargowall start` exits with status 3. The ledger records
the posture on the start command as it decides, so no wrapping of the error
on the way out can hide it. The action fails the step on either, even under
`fail-on-unsupported: false`, which is for a runner that cannot run
cargowall at all: this one can, just not with the enforcement this run's
flags, preset and policy call for, and carrying on would run the job with no
firewall. The exit status needs no file, so a sentinel that could not be
written (a full `/tmp`, a directory planted at its path) does not lose the
refusal. The sentinel's format, writer and readers, lives in
`cmd/sentinel.go`.

**A scope decided once Docker answers.** Where the hook's scope reads the
daemon's runtime (a private cgroup namespace, or a pid namespace of our own
in the host's), a daemon still starting at startup, its socket silent or
refusing, has shown nothing of where its containers' tasks will be, and has
started none. The hook is not refused for it: it loads at once with the
scope every other rule gives (`podenv.Shape.HookScopeOrPending`), limited to
our own cgroup and the cgroups our pid namespace's tasks enter where a tree
read as ours alone would otherwise be judged whole (whatever cgroup our
init is in, as systemd's `/init.scope` beside the job's: the tree shows
its every task ours), and is raised as ever.
The daemon's rules are decided when it answers its tracker, once startup is
done (`scopeDecision`, which probes it again with `Recheck`): they confirm
the hook, with one Info, or find the daemon's containers outside its scope.
A recheck that finds it answering its tracker but not the probe probes it
again on its own, from 250ms doubling to 5s, until it decides: the
tracker's event stream stays up once connected, so no later connect can be
counted on.
That scope never reaches a task outside our pid namespace, so a refusal then
only leaves the daemon's containers unjudged by the hook, which stays up,
and `--tls-sni` riding it, for everything it reaches. The posture is lost
all the same (`postureLedger.loseLate`): recorded at off with its reason,
the posture record rewritten for the summary, an Error for a fail-closed
rung and a Warn otherwise, and never a refused startup, the job being under
way. A fail-closed rung's loss is a refusal too late to refuse startup: the
failure sentinel names it, `refused=container-egress`, written when it is
decided, with a reason that is not a startup's, and `cargowall start` exits
with status 3 at shutdown. The decision waits for the ready sentinel, so no
reader waiting on either takes it for a refused startup. On GitHub-hosted
runners nothing stops cargowall before the VM goes, so the job fails on it
only where the action's post step reads the sentinel. A daemon that never
answers its tracker made no container: the posture stands as applied, with
one teardown Info. One that answered it but never the probe may have had
containers outside the hook's scope, so at teardown the posture is lost, as
above. A recheck still running at teardown is waited for, up to 3s, and
decides as it would have; one that has not finished by then is a probe
that did not decide, and the posture is lost, saying so. Before startup was
done nothing was put to use, and teardown says nothing of it. Between the daemon answering and the recheck (unix_diag, `GET /info`:
well under a second), its containers are judged by the hook as loaded.

**One post-verdict pipeline.** Both hooks feed the same steps in
`pkg/events` (`outcome.go`): hostname/CNAME resolution, late-allow
reconciliation, the audit record, and the block notification. `processEvent`
supplies TC packets; `ReportVerdict` supplies cgroup verdict records. This
matters because a cgroup drop is the *only* event source for the traffic it
kills — the packet dies at `ip_finish_output`, before the TC qdisc — so if
that path were thinner, denials under `--container-egress=enforce` would silently lose
late-allow self-healing and hostname attribution. Container identity is
attached as decoration by `pkg/containers`; it never owns the outcome, since
most cgroup verdicts are host processes with no container at all.

**Shadow mode is intentionally dual-sourced.** In shadow, the cgroup hook
emits `cgroup_would_block` for a flow *and* TC still enforces it, possibly
emitting `connection_blocked` for the same flow. Both lines appear in the
audit log by design — that is how the two hooks' opinions are compared. The
summary and OTLP exporter exclude would-blocks so counts stay honest, and
any other consumer must do the same: **never sum `cgroup_would_block` with
`connection_blocked`**, and never treat a would-block as a policy outcome.

**Behavior changes to know about:**
- A cgroup drop surfaces at the socket layer rather than TC's silent
  blackhole — but the UX differs by protocol. UDP `sendto()`/`sendmsg()`
  fail fast with `EPERM`. TCP does NOT fail fast: the SYN is dropped in
  `ip_finish_output` and `tcp_connect()` short-circuits only on
  `ECONNREFUSED`, so the SYN retransmits from the timer and `connect()`
  eventually returns `ETIMEDOUT` — which is why originbpf.c's emit dedup
  expects blocked-flow SYN retransmits.
- The hook sees traffic TC never did — loopback (including the DNS proxy's
  own DNAT'd `127.0.0.1:53`) and the docker bridge. Loopback is carved out
  both in BPF and as a userspace `127.0.0.0/8` + `::1/128` allow rule;
  ICMP/ICMPv6 and IPv6 multicast are passed for PMTU and NDP: TC judges
  ICMP and ICMPv6 by the destination's rules, and this hook records the
  ICMPv6 TC can deny for TC's event to join, as it does ICMP. Docker bridge
  subnets are the same local-only class but are carved out via a map this
  collection OWNS (`map_local_nets`, never shared with TC) rather than the
  policy: subnet values are discovered from container config — i.e.
  workload-influenced — so they must not be able to widen off-host
  enforcement. A carved subnet exempts traffic only at this hook (returning
  it to its pre-3b unpoliced-locally posture); traffic leaving via the
  TC-attached interface still meets TC's untouched verdict, and a test pins
  that isolation. Because TC attaches to one interface (multi-interface
  hosts have pre-existing TC blind spots), entries are also validated
  before writing: only bridge-driver networks (their routes are on-link by
  construction; macvlan/ipvlan subnets are physical-network space and stay
  adjudicated), width-capped at /16 (v4) / /64 (v6), and refused when the
  subnet contains a real host interface address — claiming VPC/LAN space
  the host lives in is a bypass attempt, not a bridge. Coverage: networks
  are enumerated directly (GET /networks — no dependency on live
  containers), before the mode is raised (`preallowLocalNetworks`) when the
  daemon answers at startup, at the top of every tracker session
  (`carveNetworks` in reconcile, the first of them included, which is how a
  daemon that comes up after cargowall gets its bridges carved, and how
  networks made during a stream gap do), and on network-create events
  thereafter, with per-container discovery as the backstop. Consequence, by
  design: container↔container and host↔container
  traffic on docker bridges is open under `--container-egress=enforce` — the policy
  governs what leaves the machine, exactly the scope TC enforced;
  inter-container isolation is docker network segmentation's job, not this
  firewall's.
- The DNS proxy's upstream queries carry `SO_MARK 0xCA12` and are exempted
  before any verdict, so a policy race can never let the proxy self-block
  the lookups that populate the allowlist.
- Container traffic denied by policy is dropped pre-NAT, so TC never sees
  it: the cgroup hook is the sole event source for those blocks, and its
  events carry native pid/step/container attribution with no join needed.

### DNS and per-step policy (decided 2026-08-08)

**Rule: DNS-path attribution is audit-only. No phase — current or future —
may use a DNS-derived ordinal as an enforcement input.**

**Host-path outcome taxonomy:** every host `dns_blocked` event
carries `step_attr_outcome` — how the sock_diag lookup (client source
address → cookie → `map_sock_step`) resolved: `ok`, `untagged` (socket
found but its cookie has no `map_sock_step` entry — the owner is outside
the tagged subtree, or the socket predates attach), `not_found`,
`ambiguous_wildcard` (≥2 wildcard-bound candidates — declined, since
misattribution is worse than none), `dump_error`, `shed` (flood
back-pressure). Owned by `events.StepAttrOutcome` next to `AuditEvent` so
JSON, OTLP (`cargowall.step_attr_outcome`), the summary bucketing, and the
CI gate (`enforce.sh dns-attribution`, all-of-subset on `ok` + real
ordinal) share one vocabulary; events also carry the owner's pid/comm from
`map_sock_pid`. The summary routes `untagged` into its own "Host services"
tier — the found-but-untagged residue, in practice systemd units and
daemons — distinct from the unknown bucket that keeps the genuine lookup
limitations.

Binding on today's code, not just the future: `Tracker.LookupClient`'s
ordinal reaches no enforcement path. It DOES fan out as an audit
approximation (the `dns_blocked` event, and from there the summary's
per-step grouping, the SaaS push, and OTLP's `cargowall.step_ordinal`), so
consumers see a per-step-looking label that is really per-container
last-writer-wins. `DecorateVerdict` is the site one line away from
regressing this rule: it holds a `*containerInfo` and must keep stamping
only `ContainerOrigin`/`ContainerID` — never `effectiveOrdinal` — onto
connection outcomes.

**Why the signal is unfit for policy** (scoped precisely — container
identity is NOT the problem): a DNS query identifies the *container* (its
IP is unique per bridge network), but not the *process or step* within it.
One container spans steps (`effectiveOrdinal` is birth step overwritten by
each `docker exec`), and for embedded-resolver forwards on user-defined
networks the querying process's identity is laundered by the proxying
itself — the forwarding socket lives in the container's netns but is
created by dockerd, so socket-based lookups don't return "unknown", they
confidently return dockerd. Per-step granularity from this signal is not
achievable by any hook placement; per-container granularity is too coarse
to select policy with.

**The split** (what the per-step phase builds instead):
- *Query filtering stays run-wide and step-agnostic.* All of today's
  allow paths — rules, CNAME-derived allowances, search-domain suffixes,
  the default action — remain without a step dimension, and step rules
  join them as a union: a name any step's own rules allow, or one a
  CNAME chain rooted at a step's rule leads to, resolves for every step
  in the run. So a step's hostname rules widen query filtering for all
  of them; a step rule `**.com` opens every `.com` name run-wide, and
  patterns with no literal label (`*`, `**`, `*.*`) are rejected at
  load. The job's denies still win: a name the job's rules deny resolves
  for no step. Residual risk, stated honestly: this concedes cross-step
  DNS exfiltration. A compromised step may query any domain the run
  allows for anyone, and the connection verdict cannot see that channel
  (the query rides the proxy, whose upstream socket is mark-exempt).
  Accepted because the alternative rests on the unfit signal above;
  revisit only with a genuinely causal mechanism, none of which is
  currently known.
- *Per-step rules live at the connection verdict.* A step may carry
  allow rules of its own, added to the job's; mode and default action
  stay the job's. The rule maps hold rules by policy (policy 0 is the
  job's), and a step's own rules sit under a policy bound to its ordinal
  in `map_step_policy`, once, when the step is identified. Both hooks
  decide the same way (`verdict_allowed_v4`/`_v6` in `verdict.h`): the
  job's rules first; where they decide nothing (no LPM match and no
  wildcard port entry, or a port-specific match whose port is not listed
  and no wildcard port entry), the rules of the step tagged on the
  socket, read through `map_sock_step` and the tag's binding, may allow;
  the job's default action decides the rest. A step's rules can only
  turn the job's silence into an allow, never into a deny, so a step
  gets all the job gets and never less, and anything with no step policy
  (an untagged socket, a sentinel or unbound ordinal, a step not yet
  identified) gets the job's rules alone: every gap is fail-closed.
  Explicit job denies hold for every step. One requirement keeps that
  true for hostname denies, which the kernel can't see: under a deny
  default the DNS path writes nothing for a name the job denies, it only
  withholds the allow, so in the maps a job hostname deny looks like no
  rule at all. A name the job's rules deny therefore gets no step
  install, and teaches no step a CNAME chain, on any port, even where
  the job's deny names only some ports: the step loses its allow for the
  whole name, which is fail-closed. A CNAME hop counts the same: a
  step's chain stops at the first name the job's rules deny, and nothing
  at or past it is the step's, however the chain is split across
  answers; the backfill installs for a step only addresses the proxy
  itself answered for the name, whose hops it saw, never one a
  system-resolver or reverse lookup put to a name. Each step allow
  withheld so is logged once, by step and denied name. A job CIDR deny
  is different, and the asymmetry is deliberate: it is written as a deny
  entry whatever the default, and the kernel enforces it port by port,
  so a step may allow a port a job CIDR deny doesn't name, where a job
  hostname deny withholds the whole name because under a deny default
  userspace writes nothing per port for it. One thing can hide a job
  CIDR deny from the job's lookup: an entry nested inside it (a
  port-specific job entry, or a narrower deny on some ports), whose port
  misses end the lookup in silence instead of at the deny around it. So
  no step entry may let a step allow what a job CIDR deny covers either:
  a step write inside one is withheld on the ports it covers (whole,
  where the write is on all ports and no entry can say "all but those"),
  and a job deny inside a step's prefix is carved out of the step's
  policy, as deny entries that a miss can't fall through to a step
  wildcard past. The carves are written before the prefix, which is
  withheld if one is refused, so a refused carve costs the step the
  prefix, never the job its deny. Each carve and prefix is written all or
  none: what landed of one the map refused part-way is taken out again,
  and a prefix whose removal a failed delete leaves unconfirmed keeps its
  carves, as a written one does. Host routes and whole-space wildcard
  port denies can't be hidden, and aren't gated. An explicit `0.0.0.0/0`
  or `::/0` job deny on all ports, often written beside a deny default
  where it adds nothing for the job, therefore withholds every step
  write in its family; the sync warns, per step. Every sync rebuilds the
  step tier against the denies it wrote, clearing the step entries
  before it, and the tracked-hostname backfill that follows re-installs
  the DNS path's. A load-time constant (`step_rules_enabled`) turns the
  step lookup on in both hooks exactly when the policy loaded at startup
  has steps and step attribution is on (without it no socket carries a
  step), and prunes it otherwise: then neither the bridge stamp's port
  programs nor its link watcher start either. It is read once, from the
  policy in hand before the tcbpf load (`loadTcObjects`); nothing delivers
  a policy after the load, and a reload path that ever did would have to
  reload the collections to change it. A kernel whose verifier rejects the
  gate-on load of either collection loads it again with the gate off: the
  steps lose their own rules, which fails closed, never the hook. Then, as
  when step attribution is off or the step tracker doesn't start, the
  policy's step rules are dropped with a Warn naming why
  (`config.Manager.StepRulesLost`): nothing judges a step by them, so
  nothing installs or scopes for one, which would only narrow the job's
  flows, and no query passes the filter on a step's rules alone. A drop
  after the load leaves the hooks' step lookups in, finding no binding,
  and the bridge stamp off. Step rules take effect only while L7 runs
  (`--tls-sni` observe or enforce), since no step may be bound while its
  DNS installs can't be name-scoped (below): with `--tls-sni` off they are
  dropped before the tcbpf load, and where L7 doesn't start (no cgroup
  hook, or the oracle fails) after it. Every drop is the `step-rules`
  posture's loss: the summary's postures table names why, and the postures
  record carries it to the action. It is never fatal, the steps getting
  the job's rules. The data plane and the policy's `steps` fill the tier
  (below), and the step binder binds each step to its policy (*Binding*,
  below). It keys off the config manager (`HasStepRules`,
  `StepRulesLost`), never a collection's gate (`StepRules()` on the
  objects), which such a drop leaves on.
  - *Where a step's rules come from.* The policy's `steps`, one
    `{id, rules}` per step, in the local `--config` (env-var config carries
    none, and a load replaces them wholesale, as it does the rules). The id
    is the step's workflow `id:`, in GitHub's syntax; ids starting with `__`
    are the runner's own, and two that differ only in case name one step.
    Rules are allow rules only, through the job's normalize, validate and
    merge, and a key the schema doesn't know fails the load. Each step with
    rules gets a policy, numbered 1..N in config order, at most `0xFFFF` so
    every one fits a stamp. Under a default-allow job, steps would add
    nothing, so they are dropped with a Warn.
  - *How they reach the maps.* A step's CIDR rules are written under its
    policy at sync, after the job's (`UpdateAllowlistTC`). Its hostname
    rules' IPs come from the DNS path. An answer for a name some steps'
    rules allow, or one a CNAME chain rooted at such a rule leads to
    (learned per step, apart from the job's derived allows), is installed
    under every one of those steps' policies, whichever step asked, at
    resolution and in the tracked-hostname backfill. No path writes such
    an IP under policy 0: that would hand one step's allowance to every
    step and to untagged traffic. A name the job's rules deny, on any port,
    gets no step install: under a deny default the job writes nothing for a
    name it denies, it only withholds the allow, and a step entry would
    fill that silence (above). Requirement: no step may be bound to its
    policy unless its installs are L7-scoped, or a step's own entries
    would open a shared edge IP to it on any SNI; so steps are bound only
    while L7 runs (above). Under `--tls-sni=observe` L7 drops nothing, so
    there a bound step reaches a shared edge address its installs opened
    on any name, as the job does one its own installs opened: its exposure
    there is the job's own, no more. Step installs are scoped: a step's
    DNS install scopes its address for the name once the firewall admits
    the install and before any of it is written, as the job's does; an
    install whose scope can't be written (the scope map full, say) is
    withheld, never open unscoped, and one the budget refuses scopes
    nothing. Step scopes take room only in the steps' share of each scope
    map, its size less the job's 4096, so the job's scopes have room for
    at least 4096 addresses however many step installs there are, and a
    scope written for an install the rule maps then refuse is taken back,
    unless another install holds the address's scope. The tracked-hostname
    replay scopes the step installs again, first, after its scope flush,
    and under one hold of step installs with the flush, which each install
    also takes from its scope to its record, so none is scoped before the
    flush and recorded after it. Each address's record keeps, for each
    policy that holds it, the latest few names its installs there were for
    and their ports. A policy stays while it allows any of its own names;
    one that allows none any more (the chain to it expired, say) is
    withdrawn, and its names and ports leave the record and the scope. The
    address is scoped again on the kept holders' ports, by the first of
    their names that still has forward-resolution evidence; with none,
    every install there is withdrawn. The lost holders are withdrawn
    first, and one whose withdrawal fails stays open there, so its ports
    stay in the scope and it stays in the record for a later replay to
    withdraw. No replay runs after startup today, so one stuck at the last
    stays open, under the scope or, when the address can't be scoped
    again, without name enforcement, for the rest of the run. Past a
    holder's few names its oldest chain name goes first and a rule's name
    last, since a rule's never expires. A withdrawal takes out everything
    the policy's DNS installs added at the address, whichever name they
    were for, and keeps what the sync wrote there for it, its own `/32` or
    `/128` CIDR rule or a carve. One exception is the job's own (SCOPE IFF
    BOUND): an address no forward resolution bound to its name, a local
    alias's or one whose evidence the binding store evicted, is installed
    unscoped and stays L4-governed. A step install's scope holds for every
    flow to the address, not the step's alone: a job flow there, through a
    job CIDR allow say, must present a name the job's tiers allow, as at
    an address a job hostname resolves to. The kernel stamps each punt
    with the step policy its socket is judged by (`l7_event.step_policy`),
    read with the punt, so a binding that lands after it can't change the
    judgement; the oracle admits the name by the job's tiers first and
    then by that policy's own rules and chains, never past a job deny and
    never for a name the job denies on any port. A step bound to its
    policy therefore reaches a shared edge address only by the names its
    rules allow there. A step's install re-reports as late-allowed only
    the recent blocks of the steps bound to its policy (`RecentBlocks` is
    kept per step ordinal), never on a port a job CIDR deny holds there,
    and the summary supersedes a block only by a late-allow of its own
    step; a job install re-reports everyone's. Requirement: the
    ordinal-to-policy lookup a step's late-allow reconciles by runs under
    the recent-blocks buffer's lock, so it must not take a lock held while
    blocks are consumed. The late-allow from the event pipeline asks the
    step tier too, for a block by a bound step whose name the job's rules
    don't allow (`dns.Server.LateAllowStep`): it opens the address under
    that step's policy alone, by a name the proxy itself answered the
    address for, never one a reverse lookup put to it, whatever the
    address's owner says. Only a verdict from a socket of cargowall's own
    network namespace asks it, its source being one of the namespace's
    addresses (listed at most every 5 s; on an ARC pod the pod's, which
    dind's dockerd shares, while its containers send from their own), and
    never one the tracker classifies as a container's: a container's, a
    nested namespace's or another runtime's packets aren't stamped there,
    so TC judges the retry as the job's, and the step's rules opening the
    address need not let it through. Such a drop is marked so for the
    re-reports too (`AuditEvent.jobJudged`, as a TC event with no socket
    is): neither a step's install nor its binding re-reports its block,
    which stays reported until the job's rules open the address. And
    anything that reloads step rules at runtime must clear the step
    policies' entries, the DNS path's included, before installing:
    policies are numbered per load, so a kept entry would be another
    step's. It must clear the step tier's scope
    record with them, for the same reason: the installs it records are
    gone, under the old load's policies. The sync does the first (above);
    today it runs once, at startup, over an empty step tier. A runtime
    reload that cannot clear every step entry must treat the step tier as
    failed (write no step entries, Warn), or plan the survivors' prefixes
    as unconfirmed so their carves are kept: the rebuild plans as if the
    maps held no step entries, so a survivor is gated against nothing in
    the new tier. And anything that backfills at runtime must keep the
    backfill's record of the CNAME hops each answered address came through
    open until it has run: the startup backfill drops it once it is done,
    since every answer after it is installed at answer time against its
    own chain, and a backfill that finds it dropped installs nothing for
    steps (a missing record would read as a chain with no hop the job
    denies). The cost is an answer that raced the startup load and that
    neither installed: it waits for its name's next answer, which fails
    closed. A run without step rules drops the record sooner, once they
    are final: at its policy's load, or, for a run that loaded none (a
    failed fetch, a hook's nil policy, a failed file load), when the tcbpf
    load settles them to none.
  - *Capacity.* The rule maps are sized at load from the policy in hand
    (`bpf.SizeRuleMaps`), read once: no path loads a policy after the tcbpf
    load, and one that did would have to reload the maps itself. Without
    steps they hold 4096 entries each, as before step policies, so a job
    with no step rules pays nothing for them. With steps they hold 16384:
    the steps together may hold 12288 in each, and the 4096 the job had
    stay the job's, so what the job can install never depends on the
    steps. A step write that would take more is refused whole, with a
    rate-limited Warn, and that step gets the job's rules there. The job
    takes priority over steps for room: its own policy may hold more than
    its 4096, and room it takes past them is room the steps lose; a step
    write the map then has no room for is refused the same way, the Warn
    naming the job's entries as the cause, and the steps' share of that map
    holds at what they have from then on, so a later write is refused at
    admission, before it scopes or writes anything. Entries are allocated as they
    are written (`BPF_F_NO_PREALLOC`), so a map's size costs memory only as
    it fills, beyond each hash's bucket array.
  - *Which step a socket is judged as.* Its tag: the step of the last
    tagged thread to connect it (TCP and UDP; ping from 6.1) or to send
    on it as UDP through an address or IP-level control messages (which
    run the sendmsg hook even on a connected socket), and until then of
    the thread that created it (`cgroup/sock_create` runs for user sockets
    of the inet families). Raw and ping sends, raw connects, and untagged
    threads never re-tag. So for TCP and UDP the step whose thread aimed a
    socket is the step judged. A container's processes are tagged when
    dockerd reports the container started, or an exec run in it, with the
    step running at that moment (see Container Attribution), so a service
    container started in step 2 is governed by step 2's policy for its
    lifetime unless an exec re-tags it. The tag is by time, not by cause:
    whatever drives dockerd while step 2 runs starts containers with step
    2's tag. Two things keep the time honest. A step starts at its root's
    fork as the kernel timed it (`bpf_ktime_get_ns` on the fork event,
    and on the exec event too, for a reader that lost the fork's), not
    when the reader got to the event. And a root identified as no step
    (a runner helper, or a copy of Runner.Worker that exits without
    exec'ing) does not end a step whose root is still running; one forked
    between steps (a step root's exit is recorded too) does, and is bound
    no rules, so what it starts gets the job's rules, not the ended step's.
    A root not identified yet, or never, counts as a step, and is bound no
    rules. The runner's own docker CLI calls carry no step environment:
    "Initialize containers" starts job and service containers before any
    step, so they resolve to those calls and get the job's rules, as does
    whatever a local action's image build starts, between steps. The
    `docker run` of a container action, and the `docker exec` a container
    job runs each step as, carry the step's environment, so the action's
    container, and each step's exec, get that step's tag. A step root's
    end lost (the ring full, or `map_step_live` full at its exec) leaves
    it running as far as this goes, until the next step starts: what a
    no-step root forked in that window starts gets that step's rules,
    wider than the job's but no wider than the step that last ran. The
    kernel counts each lost end, and the tracker warns, naming the step.
  - *Binding.* The step binder (`cmd/step_binding.go`) writes
    `map_step_policy` once a step, when the tracker identifies it at its
    root's first exec: the policy of the step's id, if its rules have one.
    Ids compare without case, as GitHub compares them and as the load does
    in refusing two that differ only in case, so at most one policy
    matches; the runner hands a step its id as written, and the CI e2e
    names the step in another case. A composite action's steps carry the
    outer step's id (the CI step-identity check), so they are bound as the
    outer step. A step never identified (its exec event lost) or not yet,
    one whose id has no rules, and one the map has no room for (4096
    bindings, warned of once) get the job's rules, which fails closed. The
    binder is armed only once the step rules have settled with some left
    (above), and the tracker keeps the steps it identifies before then for
    it (`steps.Tracker.SetOnIdentified`), so none is missed. A step is
    identified after its program starts, so its first connections can be
    judged as the job's: once it is bound, its recent blocks its policy
    now lets through, by the verdict over the maps
    (`firewall.Firewall.Allows`), are re-reported as late-allowed, under
    its own ordinal (`dns.Server.ReconcileBoundStep`), never a
    container's, nor one TC saw with no socket whatever enrichment
    attributed it to, nor a hook drop the step tier may not answer for
    (above), whose packets TC may still judge as the job's, and
    by a name rule only where the proxy answered the name for the address.
    That verdict is L4's: at an L7-scoped address, a retry the step
    reaches by a CIDR rule must still present a name allowed there, so a
    re-report can claim a retry L7 then drops, as the job tier's can. The
    binder's lookup is the one the DNS path's per-step late-allows
    reconcile by (`dns.Server.SetStepBindings`).
  - *What per-step rules do not separate.* They bound what each step's own
    processes reach. Steps of one job share a uid, the workspace and
    dockerd, so a step can shape what a later one runs, or share a socket
    with another (two steps' threads sending on one unconnected UDP socket
    can each re-tag it between the other's send and its packet's verdict,
    and a step sending on a ping or raw socket another made, or connecting
    a raw one, is judged as its maker): between steps that do not trust
    each other, the boundary is the job.
  - *Where the two hooks differ.* Both read the same tag for the same
    socket, with two exceptions. TC sees a bridge-networked container's
    packets post-NAT with no socket, and reads the step's policy from the
    bridge stamp instead (below). And a SYN-ACK is sent from a request
    socket, which TC reads as untagged (the job's rules) while the cgroup
    hook reads the listener's tag; the stricter wins, fail-closed.
    Accepted sockets carry no tag, so both hooks judge them by the job's
    rules.
  - *The bridge stamp.* `cw_tc_br_stamp`, at the TC ingress of each
    Docker bridge port (a container veth's host end), still sees the
    container's socket. That hook runs in `__netif_receive_skb_core`
    before the port's rx_handler, `br_handle_frame`, and the first orphan
    on the path comes after it: br_netfilter's `setup_pre_routing`, under
    `br_nf_pre_routing` in the bridge's input, where
    `bridge-nf-call-iptables`/`-ip6tables` are on (as Docker sets them),
    else `ip_rcv_core` (since 4.19, 9c4c325252c5, below the 5.8 floor).
    The veth crossing and the bridge's own input orphan nothing (read at
    v5.15 and v6.6). For a socket whose step has a policy the program
    writes `0xCA1B0000 | policy` into the packet's mark, which rides the
    bridge, br_netfilter, forwarding and NAT to the uplink, where
    `cw_tc_egress` reads it for a packet with no socket, and only then. A
    stamp can only add a step's allowances: a packet that reaches the
    uplink without one is judged by the job's rules, never wider, so a
    kernel that broke the premise would leave container traffic
    fail-closed. A container cannot forge a stamp: the mark is cleared as
    a packet leaves the container's namespace, and the port program clears
    a stamp it did not write. It stamps no packet that already carries
    another mark, nor a policy past `0xFFFF`. Premises: no rule of the
    host's sets or changes a forwarded packet's mark in the `0xCA1B` range
    between the port and the uplink, and every container path to the
    uplink either clears the mark at a namespace boundary or carries the
    container's socket. Where neither holds the root premise does: a
    root-installed program ahead of the stamp at a port's head, or on a
    path that crosses no stamped port (a plain routed veth, macvlan or
    ipvlan, whose packets a container with `NET_ADMIN` forwards), can set
    a mark that is read as a stamp; dockerd grants `NET_ADMIN` to any
    caller, and a step that can drive dockerd is beyond step rules anyway
    (see Sudo lockdown). `cmd/bridge_stamp.go` keeps the program on every
    port there is: rtnetlink's interface events (`network.WatchLinks`)
    say which veths have a Docker bridge (`network.DockerBridge`'s names,
    or one the container tracker reports) for their master, by index,
    and a listing makes up for events the kernel dropped. It runs only
    with step rules on.
  - *Checking the premise.* The port program counts the IP packets that
    reach it with no socket (`map_br_sockless`, per CPU;
    `TcBpfObjects.BridgeSocketless` sums them), on whatever kernel the job
    runs: a container's own flows keep the count at 0. Packets with no
    socket by nature count too: IGMP reports, which the kernel builds
    without one (a container joining an IPv4 group sends them), and
    packets a container forwards from a namespace of its own (a nested
    netns, docker-in-docker). IPv6's neighbor discovery and MLD carry the
    kernel's socket, and don't count.
  - *Host-only step rules.* Where the stamp cannot apply, a container's
    traffic gets the job's rules at TC, never wider: a port the program
    could not be attached to (warned), a port's packets before the attach
    lands (on a bridge with a name of its network's choosing, until the
    stamp has taken the tracker's report of it, which it does on a worker
    of its own; `docker0` and `br-<id>` are known from the start), a
    daemon whose bridges are in another network namespace, and a run with
    no container tracking. Step rules then reach the host's
    processes alone.
  - The denial UX above applies: UDP fails fast with `EPERM`, TCP times
    out.

**Follow-ups deliberately NOT adopted as written** (each has a verified
flaw; redesign before building):
- Join-store lookup for direct-bridge DNS clients: the store keys by
  destination tuple only, and container→gateway traffic is not MASQUERADEd,
  so distinct netns port spaces can collide on `(bridgeIP, 53, UDP,
  srcPort)` and name the wrong container with no ambiguity signal; all
  container DNS shares one key under `perKeyMax`; the ringbuf reader races
  the query handler; and embedded-resolver forwards resolve to dockerd (see
  above). Usable only as a hint gated on source-IP agreement with the byIP
  index, never as a replacement for it.
- Active-ordinal set per container: requires handling the `exec_die` event
  (the tracker currently drops it unmatched) plus exec-id→ordinal
  bookkeeping, or the set only grows. "Strictest member" is undefined over
  opaque ordinals — on disagreement, degrade to the container-unattributed
  tier, the codebase's one existing ambiguity vocabulary.

### L7 destination-identity enforcement (TLS SNI / HTTP Host / QUIC)

The L3/L4 verdict allows a destination IP. A hostname rule resolving to a
shared CDN/edge IP (Cloudflare, Akamai, Fastly) therefore opens that `/32` for
**every** tenant behind it, and the L4 verdict cannot tell two tenants apart.
This layer pins *which* hostname a flow to a DNS-derived IP may reach: the
kernel decides whether a segment needs adjudication and punts it, a userspace
oracle is the only name matcher, and the verdict is written back so the
client's retransmit is admitted or dropped in the kernel. It can only turn an
L4-allowed flow into a deny, never widen one. Off by default; `--tls-sni`
walks it up an observe → enforce → enforce-pinned ladder.

**See [design-l7.md](design-l7.md)** for the full rationale: the punt/oracle
split, the identity gate, QUIC connection-attempt identity and the coalesced
walk, the per-IP binding, the verifier budget that shapes all of it, and the
documented residuals.

## GitHub Actions Integration

- **DNS redirect:** one nftables table of cargowall's own, `inet cargowall`, redirects all outbound DNS (port 53) to `127.0.0.1:53`, and IPv6 DNS to `[::1]:53`, exempting sockets marked via `network.MarkDNSProxySocket` (`SO_MARK` `0xCA12`: the proxy's upstream client, its listeners, and the startup stub peeks). The systemd-resolved stub (`127.0.0.53`) is DNAT'd explicitly so a stub-following client's own socket reaches the proxy — attribution intact, no invisible warm-cache serving; `127.0.0.1` itself (the proxy listen) stays un-DNATed, and nss-resolve's D-Bus lookups remain covered by the attach-time cache flush. Install and teardown both flush dport-53 conntrack entries (ctnetlink): nat verdicts are stamped per flow at its first packet, so pre-install DNS flow state would otherwise keep bypassing the proxy (and post-teardown state would keep DNAT'ing to the dead proxy) until natural expiry
  - Dual-stack, because an IPv4-only redirect left a bypass: on an IPv6-first host the action picks an IPv6 `--dns-upstream`, startup allows the upstream on port 53 at TC for every process, and nothing DNAT'd IPv6 queries, so any step could resolve, or tunnel, past query filtering and attribution. systemd-resolved's IPv6 upstreams and IPv6 resolvers a policy allows opened the same way. The table is family `inet`, one table for both families so the guarantees below hold for both: every rule that reads an address, or rewrites to one, first matches `meta nfproto`, since in an inet table an IPv4 offset read on an IPv6 packet compares bytes of its source address. The mark returns and the input guard read no address, so they cover both families as they are. IPv6 DNS goes to the proxy's `[::1]:53` listener (`network.ProxyAddrIPv6`, the constant the DNAT target is derived from). Like every listener beside the primary (`dns.Server.AddListenAddr`) it binds over UDP and TCP both or neither, whose failure is the caller's to judge (`BindError`), and IPv6 is covered only once it holds: the proxy binds before the redirect is installed, and startup waits for it to have (`dns.Server.Ready`), so DNS the redirect sends there always has the proxy to reach, never whatever else holds the port. One that does not bind makes IPv6 uncovered (below) rather than failing startup in every mode. In an `ip` table the family matches are left out, its packets all being IPv4. inet nat chains need kernel 5.2, under the 5.8 floor. Container IPv6 DNS arriving on a docker bridge goes to the proxy's IPv6 container listener, on `fd97:d1fb:f215::53` on `lo`, as IPv4's goes to `169.254.0.53`: a bridge's own IPv6 address is not one cargowall can count on holding, and both families' container listeners are on addresses it owns
  - IPv6 the redirect cannot cover is a lost `dns-redirect` posture, with the IPv4 redirect kept in place: fatal under an enforcing policy, recorded under audit. That is: the IPv6 listener did not bind (loopback has no `::1`, or something else holds `[::1]:53`), or the kernel will not take the inet table, for any reason but another process holding the redirect (the install then falls back to `ip`, and `IPv6Refused` says why: an IPv4 redirect is never lost to a part of the kernel only IPv6 needs). Each counts only on a host with IPv6 for DNS to leave by, any IPv6 address on an interface other than loopback, link-local included since DNS to an on-link resolver leaves by one (`network.HostIPv6`); a namespace with IPv6 disabled, as container runtimes leave one on an IPv4-only network, has none, gets the `ip` table and has nothing to lose. The summary records such a redirect as `ipv4`, not `false`: it is in place for IPv4. Once the table is in, setup removes a leftover of the other family, so a failed install leaves the host as it was and a refusal there can only be another live socket's table: a kernel without that family (EAFNOSUPPORT, or EOPNOTSUPP before 6.8) has nothing to remove, and any other failure takes the new table back out and refuses the install, since a leftover kept would be a second redirect
  - The proxy's container listeners (`--docker-dns-interception`) are on addresses cargowall adds to `lo`, `169.254.0.53` and `fd97:d1fb:f215::53`, not on a bridge's address, which belongs to Docker and which any process can hold port 53 on (dnsmasq, a resolved `DNSStubListenerExtra`, a runner image's cache). They exist before any bridge does and don't change with Docker's addressing, so a daemon that comes up after cargowall, and a bridge made mid-job, are covered from their first container. The IPv4 one is link-local, never routed off-host, and in the /24 that dynamic link-local configuration may not pick (RFC 3927 2.1), clear of what clouds (metadata 169.254.169.254, AWS's 169.254.169.x and 169.254.170.x), NodeLocal DNSCache (169.254.20.10), kubespray, AKS, Calico, Cilium, Istio and Podman use. The IPv6 one is in a ULA /48 whose global ID was drawn at random (RFC 4193 3.2), clear of the fixed ULAs in common use (AWS `fd00:ec2::`, GCP `fd20::/20`, Cilium `fd00::/104`, Tailscale `fd7a:115c:a1e0::/48`, kubespray, kind, Istio). A DNAT to 127/8 would need `route_localnet`, which exposes the host's loopback services to every container, and one to `::1` or a link-local address cannot work from a bridge at all
  - An address is added only once the proxy holds `127.0.0.1:53` (`dns.Server.PrepareListenAddr`): a second cargowall in the namespace never gets that far, and so never touches, or removes, the first's. It is refused, and not added, when it is already assigned to an interface; when a route more specific than its range's generic one sends it through a link; or when it is the proxy's `--dns-upstream`, which the proxy would then forward container DNS to itself through (FeOS uses 169.254.0.53 as its pods' DNS). The line between generic and specific is the range's own: up to 169.254.0.0/16 for the IPv4 address, the link-local route NetworkManager and OCI images put on an uplink, and anything wider than the ULA's /48 for the IPv6 one (`::/0`, `fd00::/8`). The route checked is the one the kernel matches (`RTM_F_FIB_MATCH`, which reports its own prefix), so policy routing is taken into account, and only a unicast route through a link counts: a blackhole, prohibit, unreachable or throw route delivers to no one, and the local route the address's addition makes wins over it (the kernel answers those lookups with EINVAL, EACCES, EHOSTUNREACH and ENETUNREACH). An address whose guard (below) cannot be installed is refused too: Docker DNS interception needs nf_tables for the guards, with or without `--dns-redirect`. A refusal is that listener's bind failure, like another process holding port 53 there, by a wildcard bind say: each binds over UDP and TCP both or neither, as every listener beside the primary does, and nothing is pointed at one until it is known to hold, once the proxy is ready, neither its bridge DNAT nor a local daemon's daemon.json. For one that does not, that family's container DNS gets no bridge rule at all: a DNAT would hand it to whatever holds the address, and a drop would block DNS under an auditing policy, which promises to block nothing, while under an enforcing one the loss already refuses startup. The redirect is then a lost `dns-redirect` posture, recorded as `host`, or `host-ipv4` with IPv6 uncovered too, with the reason, wherever Docker could be present: a socket, a bridge, or bridges that could not be listed at start. On a host with none of those (`podenv.Dockerd.None`) there is no container DNS to cover at startup, so neither family's refusal costs the posture, under an enforcing policy or an auditing one, and one Info names each address not held, with its reason, in place of the warning, saying it costs nothing unless Docker is started later: such a Docker has no tracker and its daemon.json is not rewritten, so that family's container DNS would go around the proxy, unrecorded. Elsewhere, for the IPv4 one, which daemon.json points containers at, startup warns either way, with or without the redirect; an address not held is not allow-listed on port 53
  - The addresses come off at exit, after the redirect. One a SIGKILLed run left is inert: the owned table that DNAT'd to it died with that run's socket. The next run takes it over (its IPv4 address carries the label `lo:cargowall`, which tells it from the same address put there by something else; the IPv6 one's /48 is cargowall's alone), and removes it in turn. Netlink cannot tie an address's lifetime to a socket, and an address lifetime lease would let a stalled refresh pull the address mid-job
  - Each guarded by tables of its own (`network.GuardTable`): `ip cargowall_guard` and `arp cargowall_guard` for the IPv4 address, `ip6 cargowall_guard` for the IPv6 one. They go in just before the address and come out just after it, with Docker DNS interception, whether or not the redirect is in place, and are owned, like the redirect's table, by the socket that made them (unowned before 5.12, where the next run replaces what a killed run left). The addresses are on `lo`, but the kernel delivers a packet for a local address whichever interface it arrives on, so a neighbour on the uplink could use the proxy as its resolver through them. Input drops what arrives for one on the uplinks (`network.Uplinks`, read once at startup): the interface TC attaches to and each family's default-route interface, with every master above each to the top of the chain (a port's bond, the bond's bridge: `eno1` in `bond0` in `vmbr0`, or a default route on `br100` above `eth0.100`). What that misses is no worse than main, whose bridge-IP listener every link could reach: a bridged LAN on neither chain, a bridge named `br-*` (OVS's `br-ex`), which the guard admits by name as the redirect's DNAT sends from it, and an uplink moved into a bridge mid-job. An uplink that is a bridge Docker made (`docker0`, or `br-` and the 12 hex characters that start a network's ID), a default route on one say, drops its own containers' DNS to the addresses, so they cannot resolve, since on that link the guard cannot tell them from neighbours; startup warns, naming it. Input then admits it on `docker0`, `br-*` and any other bridge (`meta iifkind "bridge"`, kernel 5.1: a network named with `com.docker.network.bridge.name`, a default bridge renamed in daemon.json), and drops it on anything else but `lo`. The redirect's DNAT still matches only `docker0` and `br-*`, as before; widening it would change the DNS of libvirt, LXD and Podman bridges. Forward drops anything that would be forwarded to an address, which happens only were it gone while cargowall runs: container DNS sent to it, by daemon.json or the redirect's DNAT, would then leave by the uplink. The kernel also answers ARP for a local address on every link (`arp_ignore` 0), which would hand a neighbour asking for 169.254.0.53, a real holder of it on the link included, this host's MAC, so the arp table drops a request for it as input does. That table is best-effort: CONFIG_NF_TABLES_ARP is a kernel option of its own, off by default and missing from minimal guest kernels, and the ip table, the boundary, drops what arrives for the address either way, so a kernel without the family (an Info line) or an arp table that cannot go in for any other reason (a Warn) leaves the address added without it, no refusal and no posture gap. IPv6 neighbour discovery answers only for the receiving link's own addresses, and needs no such table. Nor may an address become a source the kernel picks for traffic of its own: for a route out of an interface with no address of the family (a Calico workload's `cali*`), it falls back to another interface's, and `lo`'s comes first, so host-to-pod traffic would leave from an owned address and meet its guard on the way back. The IPv4 address is therefore of host scope, which no such route takes, and the IPv6 one deprecated (preferred lifetime 0, valid for ever), which source selection passes over for any other; neither stops the proxy's listener answering from it. A leftover is added afresh, as the run that takes it over would add it. An address that cannot be removed at exit keeps its guard
  - Link-local resolvers: DNS for one (`fe80::…%eth0`) gets no answer, and never reaches it. A socket connected to one is bound to that interface, and after the DNAT the kernel's reroute keeps it there, where `::1` has no route: the send fails with ENETUNREACH at once, as does any IPv6 DNS from a socket bound to an interface (SO_BINDTODEVICE). An unbound socket's query reaches the proxy, but its answer, to a link-local source seen arriving on loopback, cannot be routed back, and the client times out. IPv4 has no such case: its reroute delivers a local address by loopback whatever the binding. Excluding link-local from the DNAT instead would hand those queries to the resolver, around the proxy. The cost falls on what queries such a resolver itself rather than through the proxy, such as systemd-resolved's own upstream lookups for nss-resolve on a host whose only resolver is link-local; the proxy's own upstream queries, marked, are not redirected and reach it
  - Flush mechanics (`pkg/network/conntrack.go`): one dump, of both families' entries (`AF_UNSPEC`) when the table covers IPv6 and of IPv4's alone (`AF_INET`) when it does not, + per-entry delete over `NETLINK_NETFILTER`; IPv6 entries are deleted only when the table covers IPv6, since a flush is a cost the design accepts only for flows the redirect claims — the kernel's flush path rejects `CTA_FILTER` with `EOPNOTSUPP` (filters are dump-only; verified on 6.8), the same reason `conntrack -D --dport` iterates in userspace. Netlink dumps are flow-controlled, so the default rcvbuf handles arbitrary table sizes (a 5k-entry table dumps in ~5ms, well inside the 2s deadline)
  - Scoped to dport 53: a full table flush would churn unrelated NAT state (Docker MASQUERADE bindings, established flows). Collateral within scope is deliberate: an in-flight UDP transaction costs one retry, while an established DNAT'd DNS-over-TCP stream is reset — its later packets miss the NAT verdict — which is the point at both call sites, since such a stream is either bypassing the proxy or aimed at a dead one. Loopback-destination entries (the DNAT'd `127.0.0.53` stub flows, direct `127.0.0.1` proxy flows) cost at most the same one-retry/reset when deleted: an in-flight reply recreates the entry — possibly reversed, which on `lo` matters not at all, since a reversed 127.x entry has loopback addresses on both sides and can never match a later external-resolver query. They stay in scope to keep the predicate simple, and the live test targets loopback for exactly that harmlessness. The proxy's own marked upstream flows re-match the mark return rules on recreation
  - Reverse-direction guard: those costs only hold if the client speaks first. If the first packet after a delete comes from upstream (a reply in flight across the flush, a server-side segment on a DNS-over-TCP stream), conntrack re-creates the flow with upstream as ORIGINAL, stamps a null NAT binding (no nat rules face inbound), and every later client packet rides the reply direction — which never traverses nat OUTPUT — with an original tuple (dport = client's ephemeral port) no dport-53 flush can select. For a socket-reusing resolver (c-ares/Node holds one UDP socket per server) that is a persistent, invisible bypass. The redirect therefore installs an input-hook guard, `iifname != "lo" udp/tcp sport 53 ct state new drop`, alongside the DNAT: dropping the packet destroys its unconfirmed entry, so the client's next packet is NEW forward and takes the DNAT — the already-budgeted retry/reset, now guaranteed regardless of which side speaks first. Legitimate replies ride ESTABLISHED entries and never match. Loopback is exempt (`iifname != "lo"`): a reversed 127.x entry has loopback addresses on both sides, so it can only ever match loopback tuples — it can never capture a later external query, even though stub-destined `lo` traffic is now DNAT'd — and without the exemption a stub or proxy lookup in flight across the install flush would lose its reply and sit out the resolver timeout (5s for glibc)
  - Own queries' zone: the mark's return rules alone do not keep the proxy's own queries apart from the DNS the redirect sends it. A nat chain is asked only about the packet that opens a conntrack entry, and an entry is found by addresses and ports, never by the mark. So a query sent from an address and port that a query of the other kind used within that one's conntrack lifetime (30 s after a UDP exchange) took its binding, and the chain was not asked. It was seen as the proxy refusing cargowall's own reverse lookup of a denied address, which the job's summary then listed as a denied bare IP, though the lookup's second try, from another port, went through. The redirect therefore has a `rawoutput` chain, a filter hook on locally generated packets that runs last ahead of conntrack (priority −201), which starts the marked port-53 flows in conntrack zone `0xCA12` in their original direction (`ct original zone set`). The two kinds then never find each other's entries, while a marked flow's replies, which arrive in no zone, still find it by its reply tuple and pass the reverse-direction guard as established. A zone of both directions would hide the flow from its own replies. It runs last so that it sees what the host's own chains decided first, at raw or anywhere after. A packet a `notrack` left untracked is passed over (`ct state untracked`): setting a zone tracks a packet, even an exempted one, a `notrack` does nothing to a packet that already has a zone, and a packet with no entry has none to share. A packet the host has already put in a zone of its own (a mesh sidecar's DNS capture does) keeps that zone, since the statement does nothing to it, and there the proxy's own queries share whatever that zone holds, as before. The rules match the mark first: the chain sees every packet the machine sends, and almost none carries it. The flush addresses these entries by the zone inside the tuple (`CTA_TUPLE_ZONE`), and deletes them with the rest. The chain is added once the table is in, in a transaction of its own on the socket that made the table, so the kernel's answer to it is about that one statement: by then the family and the owner flag are settled, which a kernel can refuse with the same errno. A kernel that refuses it, as one built without conntrack zones does (EOPNOTSUPP), keeps the redirect as it went in, as every kernel had it before, and a warning; whatever the refusal is, it costs only the zone. The socket is the redirect's from then on, so the answers a refused transaction leaves queued, one for each of its requests past the first error, are read off (`transactKeep`); the table's delete at teardown would otherwise read one as its own. Between the two transactions the proxy's own queries share entries as they did before the chain existed, and the install's flush, which follows, deletes what that left. The zone follows the mark packet by packet: a reset the kernel sends for a marked connection whose socket is already gone carries no mark, so conntrack looks for it outside the zone, finds no entry and passes it as invalid, and the connection's entry, closing by then, runs out on its own timer. google/nftables writes no direction for a zone set and cannot read one back, so that one statement (`ctZoneSet`) is encoded in `pkg/network/nftables.go`, from fields the library's encoder cannot reach (handed to it by mistake it panics, where it would otherwise write a valid rule with no direction), and the tests count a chain's rules from the kernel's own dump
  - Programmed over netlink, so it needs the kernel's nf_tables and no iptables or nft binary: the stock ARC runner image carries neither. `pkg/network/nftables.go` frames the messages on a socket the redirect keeps, and `github.com/google/nftables` encodes the rule expressions; its released `Conn` writes tables without flags and hides its socket, and an owned table needs both. A table of its own, rather than rules spliced into the host's nat and filter tables, makes it atomic and keeps it apart from what Docker and the host own. Setup is one transaction that builds the table, so a failure leaves the host as it was; teardown deletes it in one, so no window leaves the DNAT without the mark exemptions. Chains: `output` (nat), `input` (filter), with a container listener `prerouting` (nat), and where the kernel has conntrack zones `rawoutput` (filter, ahead of conntrack; see "Own queries' zone" above). Both nat chains run at dstnat − 1, ahead of the host's nat tables (Docker's published-port DNAT, kube-proxy's service DNAT): a flow keeps its first NAT binding, so DNS for a published container port or a service address still reaches the proxy, while the proxy's own marked queries, returned unbound, still get the host's DNAT. At equal priority the order would depend on which table registered first
  - On kernel 5.12 and later the table is owned (`NFT_TABLE_F_OWNER`) by the netlink socket that created it, which cargowall holds for the whole run. The kernel deletes an owned table when its socket closes, so a cargowall that is SIGKILLed or crashes takes the redirect with it instead of leaving the host's DNS DNAT'd to a dead proxy; only the conntrack flush is lost, and flows DNAT'd to the proxy then stall until they expire. No other socket can change or delete the table, and `nft flush ruleset` passes it over, so a job step with root cannot strip the redirect that way. Ownership guards the table, not its effect: root can still put a nat chain of its own ahead of it, or mark DNS untracked so it skips NAT altogether, and keeping job steps from root (the action's sudo lockdown) is what closes that. A second cargowall in the same netns is refused (`EPERM`), and so fails closed under enforce. Setup still replaces a table of the same name that no socket owns (add, delete, add in the one transaction)
  - Kernels 5.8–5.11 refuse the ownership flag (EINVAL; a later kernel refuses a flag it does not know with EOPNOTSUPP). `Install` asks for the table owned, and on that refusal runs the same transaction again unowned: the kernel's answer decides, not its version string, so a backport or a vendor kernel gets what it can do. The unowned table is the same redirect, with the iptables rules' old exposure: a cargowall that dies without tearing it down leaves it in place, DNS DNAT'd to a dead proxy, until the next run's add, delete, add replaces it; other processes can delete it; and teardown's delete is then the only thing that removes it, so a failed delete is retried once on a new socket and otherwise logged as an error naming `nft delete table inet cargowall` (or `ip`)
  - A redirect that cannot be installed is a lost posture, `dns-redirect`. Without it the proxy sees only clients that use it by choice; every other resolver's answers never reach the firewall, so allowed hostnames are blocked on bare IPs and read as a policy gap. Under an enforcing policy that fails startup; under audit it warns and the job summary lists it. The policy's mode decides, so the loss is reported once the policy has loaded, before the TC program attaches
  - Best-effort with a Warn at both call sites: idle entries age out in 30–120s, but an actively-used flow (an open DNS-over-TCP stream) refreshes its entry indefinitely — exactly the flow the flush exists to kill, which is why a failed flush is warned loudly rather than ignored
  - Synthetic names (#126): systemd-resolved answers `_gateway`, `_outbound`, `_localdnsstub`, `_localdnsproxy`, the machine's own hostname (its configured name and, when it carries a domain, its first label — read per lookup, so a rename mid-run is honoured; `/etc/hosts` does not always pin it, and `sudo` warns on every invocation when it fails) and the RFC 6761 localhost family (`localhost`, `localhost.localdomain`, anything beneath either) from local state and never sends them upstream. With the stub DNAT'd and the proxy's upstream deliberately the resolver *behind* resolved, they would NXDOMAIN for the whole run — REFUSED under enforce, silently under audit, where no connection is ever attempted and nothing is logged (`/etc/hosts` covers only the exact name `localhost`). The proxy relays them to the stub on its marked client socket (`pkg/dns/synthetic.go`; the mark return rules pass it through the stub DNAT, as they do the startup cache peek) and writes resolved's own answer back — uncached. `_gateway`, `_outbound` and the machine names get L4 enforcement and attribution like any upstream answer (#129): a hostname rule naming `_gateway` opens the gateway's address on its ports, a deny rule closes it, and with no rule the connection is attributed to `_gateway` rather than a bare IP. They mint no L7 forward-resolution evidence — `enforceDNSResponse(…, localAnswer)` at the synthetic call site, and startup pre-population records its answers through `dns.Server.RecordSystemCacheAnswer`, the same policy: a tracked alias mapped without evidence, a loopback listener recorded nowhere at all — because an alias is never a name the peer presents, and binding it would L7-scope the address against a name no flow can show: an all-ports allow would then drop HTTP to the host agent for carrying `Host: <ip>`. SCOPE IFF BOUND makes the omission sufficient; nothing in the L7 matcher knows about synthetic names. `_localdnsstub`, `_localdnsproxy` and the localhost family are relayed only: loopback, which the proxy's own relay and cache peek depend on, and any label under `.localhost` is accepted, so tracking them would grow the per-host maps without bound. The mDNS `<hostname>.local` form is not relayed: resolved renames it on conflict, and a `.local` query it does not synthesize is multicast to the LAN, whose answer is not local state. Ahead of the filter gate; host listeners and IN class only (a container's native path never resolved them). A stub that does not answer — resolved stopped, or never installed — sends the query down the ordinary path; `/run/systemd/resolve` outlives a stopped resolved (`RuntimeDirectoryPreserve=yes`), so directory presence is no probe, and the connection-refused round trip on loopback is the cheapest true one. The search-expanded form a stub resolver tries first (`<name>.<search>`, for a suffix on the host's own `resolv.conf` search list) is answered NXDOMAIN locally for every one of these names — what the upstream says natively — rather than REFUSED, which c-ares treats as terminal on a multi-label attempt and which therefore left `_gateway` unresolvable for c-ares clients under enforce; it is never relayed to the stub, which would send it upstream unmarked and DNAT it back into the proxy. This is specific to names resolved synthesizes, whose expanded form never exists; for a real host the expanded form is the name that resolves (#127). Residual: a machine hostname that is also a real DNS name resolves to resolved's synthesized local address rather than the upstream record — inherent to making the machine hostname resolve at all, and what the host does natively, since resolved synthesizes its own name before any upstream lookup
- **Sudo lockdown:** appends the lockdown's rules as the last lines of `/etc/sudoers`; also writes them to `/etc/sudoers.d/zz-cargowall-lockdown` as a harmless duplicate; disables competing sudoers.d files by renaming them to `*.cargowall-disabled` (for reporting); removes the runner user from sudo-granting groups (`sudo`, `admin`, `wheel`) and the `docker` group
  - Per-step rules rest on it: a step with root, or with the docker socket the lockdown leaves it (see the premise below), could re-tag its sockets or mark its packets, and could reach anything the run allows any step. They bound what each step's own processes reach, and do not isolate steps from each other: between steps that do not trust each other, the boundary is the job
  - **The rules deny first.** The first denies the user every command (`<user> ALL=(ALL:ALL) !ALL`), and the NOPASSWD allowlist follows. Sudoers is last-match-wins, so once read last they hold against any grant read before them, a group's included. Classic sudo and sudo-rs both honour it
  - **Group removal reaches later logins only.** A running process keeps the supplementary groups it started with, and every job step descends from a `Runner.Worker` that started before the lockdown. A `%group` grant therefore still matches for steps under classic sudo, which checks the process's groups; sudo-rs reads the group database. The deny-first rules are what hold against it; the removal still covers later logins
  - **The guarantee: our rules are the last lines sudo reads.** The rules are appended to the end of `/etc/sudoers`, between marker comments, validated with `visudo` before an atomic rename that keeps the file's mode and owner. sudoers is last-match-wins and expands an `@include`/`@includedir` where it stands, so lines at the end of `/etc/sudoers` are read after every `sudoers.d` file and every nested include — whatever they contain, however a grant in them is spelled, and wherever a second includedir or a single-file include points. So the lockdown needs no reader that can tell a grant in those files from an inert line. On an image whose `/etc/sudoers` grants the `sudo` group and includes no `sudoers.d` (the Actions Runner Controller image), and on a distro whose `/etc/sudoers` ends with the includedir, the block goes to the same place: the end. The block is removed by its markers when the lockdown ends, on rollback, and on a stale-state cleanup; `/etc/sudoers` is restored byte for byte, the no-final-newline case included. Nothing else in the file changes. The `sudoers.d` file is a duplicate of the same rules: read earlier on a distro that includes the directory, never read on an image that does not, and load-bearing in neither case — except as the fallback where `/etc/sudoers` cannot be replaced (below)
  - **Competing-file disabling is for reporting.** Because the appended block holds the lockdown, nothing depends on classifying `sudoers.d` files. The scan runs after the block is appended and still renames files that would otherwise grant the user (a user specification in any spelling, an `#uid`/`%#gid`, or an include), so the job summary can show them, but a miss there changes nothing: the block denies the command regardless. So a file the scan cannot inspect (a nested include in an early file) or cannot disable is a Warn, never a failed lockdown. In the fallback where `/etc/sudoers` cannot be replaced, the scan is load-bearing: a file it cannot inspect is disabled as if it competed, and one it cannot disable fails the lockdown. Disabling a file can leave an alias another file uses undefined; `visudo -c` only warns about that and does not stop the lockdown, and nothing relies on it: the appended deny-first rules are read last whatever other files' rules resolve to, and the step verification is the backstop
  - **Competing grants by id and spelling.** The reporting scan reads a `#uid`, a `%#gid`, a double-quoted name, a backslash-escaped name, a `!` negation with a space after it, and a `+netgroup` (matched fail-closed, its membership unknowable here); `#` followed by a digit is a user, not a comment. None of this is load-bearing
  - **Whose sudo: the job's user.** The lockdown takes the sudo of the user the runner's `Runner.Worker` runs as, whatever the account is called; `--sudo-lockdown-user` may name it, and must name that user when a worker is visible. Of workers of several users, the flag or else `SUDO_USER` chooses. With no worker visible the target is the flag's user, else the current user when not root, else whichever exists of the first of `runner`, `github` and `ci` and the user who ran cargowall through sudo (`SUDO_USER`, unless root). Both existing and differing fails the lockdown: either could be the job's (an operator who started cargowall before any job, a CI system's own account on a host that also has a runner account), and locking the other would verify against it and report a lockdown applied. A worker running as root fails it too, before anything else: its steps have root without sudo, which no lockdown takes away. That includes a root worker of another runner on the same host: a root co-tenant can undo the firewall too. So do workers of several users nothing chooses between, and a worker whose uid `/etc/passwd` does not name. cargowall's static build reads users from `/etc/passwd` and `/etc/group` only, so a runner account known only to a directory service (sssd, LDAP) cannot be locked down
  - **Verified as a step, as a backstop.** Once in place, the lockdown asks sudo, as the target user with the supplementary groups of the runner's `Runner.Worker` (or, when none is visible, the groups the user had before the lockdown removed any), to run a command the allowlist does not name. If sudo runs it, the lockdown is undone and fails with that reason: it does not hold, and a job told it is locked down when it is not is the worse outcome. The verification tests a small fixed set of commands, so it shows those don't escalate, not that nothing does; the deny-first rules appended as the last lines of `/etc/sudoers` are the guarantee, and this is the backstop. If sudo runs the probe as root, the lockdown does not hold. A non-zero exit from the probe means sudo did not run it as root — the lockdown holding — and is logged with the exit status and sudo's output, whether sudo refused the command or could not run for its own reason (no setuid bit, a PAM failure): a broken sudo escalates nothing. Only a probe that never ran to completion — a timeout, a signal, or an exec failure — is a Warn (unverifiable), as is allowlisting every probe command (allowlisting a shell is itself a grant of full root). No sudo to test against is nothing to verify, a Debug. With an allowlist, the verification then checks the positive half without running anything: that sudo would permit the first allowlisted command that exists (`sudo -n -l -- <command>`, which classic sudo and sudo-rs both answer by exit status, 0 for permitted). If that does not confirm it, the result is a Warn ("sudo -l did not confirm the allowlisted command is permitted"), with sudo's exit status and output, not "Verified": the allowlist may not apply — the lockdown's rules are not the ones sudo reads — or classic sudo asks a password for `-l` here (`Defaults listpw=always` or `listpw=all`), which the output shows. A lockdown that cannot be applied, or that this verification shows does not hold, has undone itself, so the job would run with the runner's sudo unchanged: that is a lost posture, `sudo-lockdown`, decided by the policy's mode like the DNS redirect's. What the posture promises is the lockdown's own guarantee: sudo, for the job's user, runs only the allowlist, verified against a command the allowlist does not name. The docker socket (below) and whatever an allowlisted command itself grants are outside it; the allowlist is the operator's. Under an enforcing policy it fails startup (`refused=sudo-lockdown`, exit status 3); under an auditing policy it warns and the job summary lists it; in policy lockdown it fails nothing. The request is the flag or the policy's `sudo_lockdown`, which overrides the flag and is applied before the postures are registered. A host with no sudo has nothing to lock down, and is no loss either: no sudo under any name it installs as (`sudo`, `sudo.ws`, `sudo-rs`, `sudoedit`, `sudoedit.ws`) in the standard directories or on cargowall's or a `Runner.Worker`'s PATH, a dangling link counted as sudo. A sudo policy file left in place is a Warn. A root worker there is still a loss. The lockdown looks on its own filesystem, so job steps in another mount namespace (a sidecar's workload, an Actions Runner Controller workflow pod in kubernetes mode) are outside it, as is a sudo off every one of those paths; so are other privilege tools (`doas`, `pkexec`, `run0`, `su`). The `visudo` cargowall runs as root (under its sudo-rs name `visudo-rs` too) and the sudo the verification probes with are a stricter search: cargowall's PATH and the standard directories only, never a job's PATH, which can name directories the job writes, and only an executable root owns and only root can write, in a directory likewise, links resolved. What the lockdown only warns about leaves it in place and is no loss: a verification that could not complete, a job step's credentials unknown, sudo reading another policy source (below), the `sudoers.d`-only fallback
  - **Premise: docker access is outside the lockdown.** Removing the user from the `docker` group does not take the socket from a running step, and access to the docker socket is root-equivalent on the host. Taking it away would take docker from every job that runs under the lockdown, so the lockdown reports it instead: a Warn when the job's credentials can write `/var/run/docker.sock` or the socket the runner's `DOCKER_HOST` names, and when that `DOCKER_HOST` is a network address, which no group restricts. A docker context selected by config file is not read
  - **Limit: an `/etc/sudoers` that cannot be replaced.** The block is swapped in by rename, which fails on a bind-mounted file — a Kubernetes ConfigMap mounted with `subPath`, or a file a container runtime binds in — with EBUSY, and on a read-only filesystem with EROFS. The file is never written in place instead: such a mount is usually read-only anyway, and a torn write would break sudo for everyone. The lockdown then falls back to its `sudoers.d` file alone — but only where that holds. `/etc/sudoers`, still readable, must end by including `/etc/sudoers.d` in a spelling classic sudo and sudo-rs both read that way, checked on bytes and refusing every disagreement, since refusing only costs the fallback. Measured against sudo 1.9.15p5 and 1.9.17p2 and sudo-rs 0.2.13, that means: `#includedir` or `@includedir` at the very start of the line, a space or tab, the path (printable ASCII, or in one balanced pair of double quotes) equal to `/etc/sudoers.d` with or without a trailing slash, only spaces or tabs, and a real newline; the line before it must not end in a backslash, ignoring trailing blanks and a CR (a continuation to classic sudo); and after it only blank lines and `#` comments both parsers skip (not `#` and a digit or `-`, which classic sudo reads as a user id, and not anything beginning `#include`). So `@includedir/etc/sudoers.d` (a syntax error to classic sudo), `#includedir/…` and an indented `#includedir` (comments to it), an unbalanced quote, a trailing NBSP, CRLF, a vertical tab or a missing final newline (each dropped by sudo-rs) are all refused. The fallback is refused, too, while `/etc/sudoers-rs` exists: sudo-rs reads that file instead, and nothing checks it. Where the fallback holds, nothing in `/etc/sudoers` is read after the lockdown's file, competing-file disabling (load-bearing here) keeps later `sudoers.d` files from overriding it, and a Warn names the weaker guarantee. Otherwise — a grant after the includedir, the ARC image's file with no includedir, any refused spelling — the lockdown's rules would not be read last, so the lockdown fails with that reason. Any other failure to amend `/etc/sudoers` fails the lockdown too
  - **Limit: sudo-rs with its own file, and other policy sources.** sudo-rs reads `/etc/sudoers-rs` in preference to `/etc/sudoers` when that file exists, so on such a host the appended rules may not be read; the lockdown says so with a Warn instead of claiming them read last, and refuses the bind-mount fallback outright. Likewise a `sudo.conf` that points the sudoers plugin at another file, or an nsswitch `sudoers:` line naming another source (sss, ldap), makes rules from that file or source decide rather than the end of `/etc/sudoers`. In each case the step verification is the backstop. None of these is configured on stock Debian, Ubuntu or the Actions runner images
- **Auto-infrastructure:** `EnsureInfraAllowed()` and `EnsureHostnameAllowed()` add rules for platform services (Azure IMDS, GitHub API, etc.)
- **Logging:** `slog.Handler` that formats messages as GitHub workflow commands (`::error::`, `::warning::`, `::debug::`)
