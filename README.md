# CargoWall

[![build](https://github.com/code-cargo/cargowall/actions/workflows/ci.yml/badge.svg)](https://github.com/code-cargo/cargowall/actions/workflows/ci.yml)
[![release](https://github.com/code-cargo/cargowall/actions/workflows/release.yml/badge.svg)](https://github.com/code-cargo/cargowall/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

**The firewall for GitHub Actions.**

CargoWall is an **eBPF-based network firewall for GitHub Actions runners** that monitors and controls outbound connections during CI/CD runs.

It protects your pipelines from **malicious actions, dependency supply chain attacks, and secret exfiltration** — with just a single step added to your workflow jobs.

CargoWall is open source and built by the team behind CodeCargo.

**Get started with the [CargoWall GitHub Action](https://github.com/code-cargo/cargowall-action).**

---

# Why This Exists

Modern CI/CD pipelines run **untrusted code** every day.

Your workflows execute:

* third-party GitHub Actions
* package installers
* build tools
* test frameworks
* deployment scripts

All with access to **sensitive credentials**:

* cloud keys
* registry tokens
* deploy keys
* signing secrets

If one dependency or action is compromised, attackers can silently:

* exfiltrate secrets
* tamper with build artifacts
* push malicious releases

This has already happened across the ecosystem.

CI/CD pipelines are now **one of the largest attack surfaces in software delivery**.

CargoWall exists to **put a firewall in front of your pipeline.**

---

# What CargoWall Does

CargoWall runs inside the GitHub runner and:

* monitors all outbound network connections
* blocks unauthorized destinations
* detects unexpected network activity
* prevents secret exfiltration
* logs all external connections made by the workflow

This is enforced using **kernel-level eBPF hooks** for minimal overhead and strong enforcement.

---

# What Makes CargoWall Different

Most CI/CD security tools are **static scanners**.

CargoWall protects the pipeline **while it is running**.

* **Runtime network firewall** — not a static scanner, enforces policy while your workflow runs
* **Kernel-level eBPF enforcement** — TC egress filters in kernel space, not userspace proxies
* **Process attribution** — every connection is traced back to the process and PID that initiated it
* **Dynamic DNS resolution** — hostname rules are resolved at runtime via a local DNS proxy
* **Audit and enforce modes** — start with visibility, then switch to blocking when ready
* **NDJSON audit logs** — machine-readable logs for compliance evidence and SIEM integration

---

# Get Started

Add the [CargoWall GitHub Action](https://github.com/code-cargo/cargowall-action) to your workflow:

```yaml
- uses: code-cargo/cargowall-action@v1
  with:
    default-action: deny
    allowed-hosts: |
      github.com,
      registry.npmjs.org
```

Hostname rules support **glob patterns** for matching dynamic hostnames:

- `*` matches exactly one DNS label
- `**` matches one or more DNS labels
- Wildcards must be a full dot-separated segment — partial wildcards like `google.co*` are not supported

```yaml
allowed-hosts: |
  github.com,
  actions.githubusercontent.com.*.*.internal.cloudapp.net,
  **.storage.azure.com
```

Underscore labels are valid rule values. `_gateway` names whatever systemd-resolved resolves it to — the runner's default gateway — so a host-side agent reached at the gateway (Firecracker/gvproxy runners such as Blacksmith put theirs at `192.168.127.1`) can be allowed by name rather than by a provider-specific CIDR. Two things to know: such a rule trusts the routing table the way any hostname rule trusts DNS, so scope it to the repository or workflow that needs it, not the organization; and `_gateway` is an address alias, never a name the peer presents, so the rule is L4-only — it opens the address on its ports like a CIDR allow and pins no L7 identity, so with `--tls-sni` on, HTTP to the agent carrying `Host: 192.168.127.1` is not an L7 miss. It needs systemd-resolved on the runner (the Ubuntu images have it): the name is answered by resolved's stub, so without one it does not resolve and the rule opens nothing — keep a CIDR on such a host.

**Search domains** whitelist whole DNS suffixes for resolution without per-hostname tracking. Typical use case: you've allowed a VPC CIDR for internal traffic and want DNS resolution to work for any name under that VPC's internal suffix.

```yaml
search-domains: |
  .compute.internal
  .ec2.internal
```

The action input above (`search-domains`) corresponds to `searchDomains` in JSON config, `CARGOWALL_SEARCH_DOMAINS` in env, and `search_domains` in the protobuf policy.

Each user-configured suffix has two effects:

- **Stripping before rule matching** — a rule for `bastion` matches `bastion.compute.internal`.
- **Bypass for unmatched DNS queries** — any name ending in the suffix passes the DNS proxy when no hostname rule matches it. An explicit `deny` rule (e.g. for `blocked.compute.internal`) still wins.

Matching is case-insensitive; when configured suffixes overlap, the longest match wins. The Kubernetes suffixes (`.cluster.local`, `.svc.cluster.local`, `.default.svc.cluster.local`) are always active for stripping only — they don't grant the filter bypass, so K8s service names must still match a hostname rule after stripping.

Suffixes must have at least two labels **and** must not themselves be public suffixes per [Mozilla's PSL](https://publicsuffix.org/); `.com`, `.co.uk`, `.com.au`, `.github.io`, and similar TLD-equivalents are rejected, and so are the Kubernetes suffixes above. In a local config file or `CARGOWALL_SEARCH_DOMAINS`, a rejected entry fails the load. In a CodeCargo policy, whose search domains merge down from the organization to the job, each rejected entry is dropped and the rest of the policy loads: one Warn line names the dropped entries and why, and a Kubernetes suffix, which is active anyway, is dropped at Info. `.home.arpa` is accepted although it is on the PSL: it is the special-use domain for home networks ([RFC 8375](https://www.rfc-editor.org/rfc/rfc8375)), where nobody can register a name (a name under it that your resolver doesn't answer goes on to the AS112 anycast servers), and hosts there are named directly under it.

The runner's own `resolv.conf` search list is honoured automatically, for **stripping only**: a stub resolver asks `myservice.corp.lan` before `myservice` on a host with `search corp.lan`, so that expanded form is judged as `myservice`. It never grants the bypass — `resolv.conf` is written by DHCP, not by you — and public suffixes on it are ignored. It is read when the proxy starts, and it is an *additional* form to match, so a host suffix never displaces the form your rules already match through the Kubernetes or configured suffixes.

See the [cargowall-action README](https://github.com/code-cargo/cargowall-action) for full usage, inputs, outputs, and examples.

---

# How It Works

```mermaid
flowchart LR
    subgraph runner["GitHub Actions Runner"]
        subgraph steps["Workflow Steps"]
            S1["npm ci / docker build / etc."]
        end

        subgraph cw["CargoWall"]
            DNS["DNS Proxy<br/>127.0.0.1:53"]
            BPF["TC eBPF<br/>on eth0"]
            Rules["Rule Engine"]
        end

        S1 -- "DNS query" --> DNS
        DNS -- "resolve & update rules" --> Rules
        Rules -- "allow/deny IPs" --> BPF
        S1 -- "network traffic" --> BPF
    end

    BPF -- "allowed" --> Internet(("Internet"))
    BPF -. "blocked" .-x Denied(("Denied"))
```

1. The CargoWall GitHub Action installs the CargoWall runtime on the runner.
2. CargoWall attaches **eBPF TC (Traffic Control) egress filters** to the runner's network interface using [cilium/ebpf](https://github.com/cilium/ebpf).
3. A **local DNS proxy** intercepts DNS queries, resolving hostnames to IPs and dynamically populating the firewall rules.
4. Outbound packets are matched against an **LPM trie** (longest-prefix match) in kernel space for CIDR and port-based rules.
5. **Cgroup socket hooks** (`connect4`/`connect6`/`sendmsg4`/`sendmsg6`, and `sock_create` for ping and raw sockets) track which process (PID) initiated each connection.
6. Events are delivered to userspace via a **ring buffer** and written to an NDJSON audit log with full process attribution.

CargoWall supports both **audit mode** (log only, no blocking) and **enforce mode** (actively block denied traffic).

All enforcement happens **inside the runner at the kernel level** — no iptables, no sidecar proxy.

---

# Standalone Usage (Other Platforms)

CargoWall's runtime is a self-contained Linux binary — the GitHub Actions integration is just one packaging of it. The same binary will run on any Linux host with a recent kernel, which makes it usable on **self-hosted runners for GitLab CI, Buildkite, Jenkins, CircleCI, or any non-CI Linux box** where you want eBPF-enforced egress control.

> For GitHub Actions, use the [CargoWall GitHub Action](https://github.com/code-cargo/cargowall-action) — it handles install, policy wiring, sudo lockdown, Docker DNS interception, and audit summary correlation for you. This section is for everything else.

## Requirements

* Linux kernel **5.8 or newer** (eBPF TC + cgroup hooks). CargoWall attaches its egress filter via the modern TCX hook on kernel 6.6+ and automatically falls back to the legacy `clsact` qdisc on 5.8–6.5, so older LTS kernels are supported. (5.8 is the floor because the in-kernel event ring buffer requires it.)
* On kernel **5.12 or newer**, `--dns-redirect` (which the `--github-action` and `--gitlab-ci` presets turn on) installs its nftables table owned by cargowall's process, so the kernel removes it when cargowall exits however it exits. On 5.8–5.11 the table is installed unowned: the same redirect, but a cargowall that dies without tearing it down leaves it in place until the next run replaces it, and other processes can delete it.
* `CAP_BPF` and `CAP_NET_ADMIN` (typically run as root, or via capabilities/systemd)
* An upstream DNS server CargoWall can forward queries to
* Ports `53/udp` and `53/tcp` available on `127.0.0.1` for the local DNS proxy (the proxy starts listeners on both)

## Build

```bash
make build       # produces bin/cargowall
```

## Configure

Drop a policy file at `/etc/cargowall/config.json` (or any path — see `--config`). See [`config.example.json`](./config.example.json) for the full schema. Minimal example:

```json
{
  "defaultAction": "deny",
  "rules": [
    {
      "type": "hostname",
      "value": "github.com",
      "ports": [{"port": 443, "protocol": "tcp"}],
      "action": "allow"
    },
    {
      "type": "cidr",
      "value": "8.8.8.8/32",
      "ports": [{"port": 53, "protocol": "udp"}],
      "action": "allow"
    }
  ]
}
```

The file is read strictly, so that a file that loads means what it says. It loads only when:
- its top level is a JSON object, with nothing but space after it;
- every key, at every level, is exactly one cargowall reads, given once (a key in another case, or repeated, is refused);
- every rule's `type` is `hostname` or `cidr`, its `value` resolves (a CIDR or IP that parses, a hostname pattern that compiles), and a job rule's `action` is `allow` or `deny`;
- every port entry's `protocol` is exactly `all`, `tcp`, `udp` or `icmp`, and `ports`, when given, isn't empty (leave it out for every port);
- `defaultAction`, when given, is `allow` or `deny`.

A rule for the unspecified address with ports is dropped with a warning, and the rest loads.

A config file that is there and doesn't load (it doesn't parse, or can't be read) refuses startup, whether `--config` (or `CARGOWALL_CONFIG`) names it or it sits at the default path, whenever it's the configuration that applies: no CodeCargo policy loaded and the run isn't in policy lockdown. A file `--config` names must also be there. The refusal is reported as a refused posture's is: the failure sentinel carries a `refused=config` line and names the file, and `cargowall start` exits with status 3, so the action fails the step even with `fail-on-unsupported: false`. A loaded policy still wins, and the file isn't read then. With no `--config` and no file at the default path (a dangling symlink there counts as no file), cargowall runs deny-all, with only its infrastructure auto-allows, as before.

In CI mode (`--github-action`, `--gitlab-ci`), an environment configuration is read ahead of any file. Whenever one of `CARGOWALL_DEFAULT_ACTION`, `CARGOWALL_ALLOWED_HOSTS`, `CARGOWALL_ALLOWED_CIDRS`, `CARGOWALL_BLOCKED_HOSTS`, `CARGOWALL_BLOCKED_CIDRS` or `CARGOWALL_SEARCH_DOMAINS` is set to more than whitespace, it is the local configuration and no file is read; a file at the default path is then logged as ignored. A variable set to only whitespace sets nothing on its own: when every one set is blank, they are logged as ignored, and the file applies. Beside one set to more, a blank `CARGOWALL_ALLOWED_HOSTS`, `CARGOWALL_ALLOWED_CIDRS`, `CARGOWALL_BLOCKED_HOSTS` or `CARGOWALL_BLOCKED_CIDRS` is ignored, and a blank `CARGOWALL_DEFAULT_ACTION` or `CARGOWALL_SEARCH_DOMAINS` refuses startup. An environment configuration that doesn't load refuses startup the same way, and so does one set beside a file `--config` (or `CARGOWALL_CONFIG`) names: set one or the other.

A refused startup exits before the firewall attaches, so a launcher must not carry on without ready: gate the job on `cargowall wait-ready` (or on `cargowall start`'s exit status), and fail it when that fails.

**Upgrading to 2.0.0:** a local configuration that breaks any rule above loaded before, and now refuses startup; the 2.0.0 release notes list every such shape. Among them:
- a config file with a key cargowall doesn't read, such as `"_comment"` or `"description"`, a key in another case, such as `"Rules"`, or a key set to `null`;
- with cargowall-action and no `config-file`, an `allowed-hosts`, `allowed-cidrs` or `search-domains` entry cargowall can't parse, such as `https://github.com` or `github.com:443/tcp`. That now fails the step, where cargowall used to run deny-all with only its infrastructure auto-allows, in audit mode too when no CodeCargo policy loads;
- `CARGOWALL_CONFIG` set in the runner's environment while the action runs without `config-file`, since the action's own environment configuration is then set beside it.

Fix such a configuration before upgrading.

## Run

```bash
sudo cargowall start \
  --config /etc/cargowall/config.json \
  --dns-upstream 8.8.8.8:53
```

By default, standalone mode does **not** install the DNS redirect or rewrite Docker's DNS config. You need to route DNS traffic through the local proxy yourself, otherwise hostname rules will never populate (e.g. the `github.com` allow rule above will stay empty and traffic will be blocked under a deny-by-default policy). Three options:

1. **Pass the orthogonal flags** to let cargowall do the wiring (recommended on CI runners):
   ```bash
   sudo cargowall start --config /etc/cargowall/config.json --dns-upstream 8.8.8.8:53 \
     --dns-redirect --docker-dns-interception --dns-query-filtering
   ```
2. **Use a CI preset** (`--github-action` or `--gitlab-ci`) — bundles all of the above plus cache pre-population, cloud metadata auto-allow and CI-specific host auto-allow; `--github-action` also turns on step attribution and the container-egress hook in `observe`.
3. **Wire it manually**: point `/etc/resolv.conf` at `nameserver 127.0.0.1`, pass `--dns 127.0.0.1` to `docker run`, add your own `iptables -t nat -A OUTPUT -p udp --dport 53 ! -d 127.0.0.0/8 -j DNAT --to-destination 127.0.0.1:53`. If you add the DNAT rule yourself, also flush pre-existing DNS flow state afterwards (`conntrack -D -p udp --dport 53; conntrack -D -p tcp --dport 53`) — NAT verdicts are stamped per flow at its first packet, so DNS flows that predate the rule (a resolver retransmit, an open DNS-over-TCP stream) keep bypassing the proxy until they expire — and pair it with `iptables -A INPUT -p udp ! -i lo --sport 53 -m conntrack --ctstate NEW -j DROP` (plus the `-p tcp` twin), or a reply in flight across the flush re-creates the flow in the reverse direction and bypasses the DNAT for as long as the socket lives. `--dns-redirect` does all of this for you.

Useful flags (most available as env vars — see `cargowall start --help`):

| Flag | Env | Purpose |
|---|---|---|
| `--config` | `CARGOWALL_CONFIG` | Path to the policy JSON file |
| `--interface` | `CARGOWALL_INTERFACE` | Network interface to attach to (auto-detected if empty) |
| `--dns-upstream` | `CARGOWALL_DNS_UPSTREAM` | Upstream DNS server (required). With `--dns-redirect` it must not be a loopback resolver (`127.0.0.0/8`, `::1`): its own upstream queries would be redirected back into the proxy |
| `--audit-mode` | `CARGOWALL_AUDIT_MODE` | Log only — don't block (recommended for rollout) |
| `--audit-log` | `CARGOWALL_AUDIT_LOG` | NDJSON audit log path |
| `--api-failure-mode` | `CARGOWALL_API_FAILURE_MODE` | Posture when the CodeCargo policy can't be retrieved: `local` (default — use env/file config), `audit` (downgrade to audit mode), `fail` (deny-all lockdown: ready sentinel withheld, failure sentinel written, process stays up). Only genuine retrieval failures trigger it — a 404/401/400 always falls back to local config |
| `--failure-file` | `CARGOWALL_FAILURE_FILE` | Failure sentinel path — written with a human-readable reason when startup fails or `--api-failure-mode=fail` locks down; `cargowall wait-ready` fails fast on it |
| `--pidfile` | `CARGOWALL_PIDFILE` | Write the cargowall pid here so `cargowall stop` can target it |
| `--debug` | — | Verbose logging |
| `--github-action` | `CARGOWALL_GITHUB_ACTION` | GitHub Actions preset: turns on `--dns-redirect`, `--docker-dns-interception`, `--dns-query-filtering`, `--prepopulate-dns-cache`, `--auto-allow-cloud-metadata`, `--auto-allow-github-hosts` and `--step-attribution`, and raises `--container-egress` from `off` to `observe` |
| `--gitlab-ci` | `CARGOWALL_GITLAB_CI` | GitLab CI preset: turns on `--dns-redirect`, `--docker-dns-interception`, `--dns-query-filtering`, `--prepopulate-dns-cache`, `--auto-allow-cloud-metadata` and `--auto-allow-gitlab-hosts`; no step attribution |
| `--dns-redirect` | `CARGOWALL_DNS_REDIRECT` | DNAT outbound :53 → `127.0.0.1:53`, and IPv6 :53 → `[::1]:53`; with `--docker-dns-interception`, also container DNS arriving on a docker bridge → the proxy's container listener of its family, on an address cargowall adds to `lo` (`169.254.0.53`, and `fd97:d1fb:f215::53` with IPv6). Installed as the nftables table `inet cargowall` over netlink, so no iptables or nft binary is needed. It is `ip cargowall`, IPv4 only, when the proxy cannot listen on `[::1]:53` (loopback has no IPv6, or another process holds the port) or the kernel will not take an inet table; on a host with IPv6, whose IPv6 DNS would then go around the proxy, that counts as the redirect applied for IPv4 only (`ipv4`). When the proxy cannot listen on one of those addresses (another process holds it over UDP or TCP, or cargowall refused it: already assigned to an interface, sent through a link by a route more specific than the generic link-local or ULA one, or the `--dns-upstream`), that family's container DNS gets no rule at all, neither a DNAT nor a drop, and goes around the proxy; that counts as the redirect applied for the host only (`host`, or `host-ipv4` with IPv6 uncovered too), wherever Docker could be present. On a host with no Docker socket and no bridge at start there is no container DNS to cover, so it costs nothing, and startup logs it at Info: only a Docker the job starts later would then resolve around the proxy, unrecorded. On kernel 5.12+ the table belongs to cargowall's process: nothing else can change or delete it (root can still add rules of its own ahead of it), and the kernel removes it when cargowall exits, however it exits (below 5.12 it is installed unowned, see Requirements). If it cannot be installed, startup fails under an enforcing policy; under audit the job summary lists it. Formerly `--dns-redirect-iptables` / `CARGOWALL_DNS_REDIRECT_IPTABLES`, both still accepted |
| `--docker-dns-interception` | `CARGOWALL_DOCKER_DNS_INTERCEPTION` | Listen for container DNS on addresses cargowall adds to `lo` once the proxy holds `127.0.0.1:53` (`169.254.0.53`, and `fd97:d1fb:f215::53` with IPv6; each guarded by nftables tables of its own, with or without `--dns-redirect`, which drop what arrives for it on the uplink or on any link but `lo` and a bridge, and, where the kernel has nftables' arp family, ARP requests for it, so interception needs nf_tables; removed at exit, and a killed run's taken over by the next), and rewrite `/etc/docker/daemon.json` to point containers at the IPv4 one (skipped for a daemon in another container, such as a dind sidecar). They exist before any bridge does, so a daemon that starts after cargowall is covered too. Each listener binds over UDP and TCP both or neither, and daemon.json is rewritten only once the IPv4 one holds; nothing is pointed at one that does not, and for the IPv4 one startup warns |
| `--dns-query-filtering` | `CARGOWALL_DNS_QUERY_FILTERING` | Filter DNS queries against the policy (blocks DNS tunneling). CNAME targets of allowed hosts are auto-permitted, so CNAME-chasing clients aren't refused |
| `--prepopulate-dns-cache` | `CARGOWALL_PREPOPULATE_DNS_CACHE` | Seed the BPF allowlist from systemd-resolved + existing TCP connections |
| `--auto-allow-cloud-metadata` | `CARGOWALL_AUTO_ALLOW_CLOUD_METADATA` | Allow IMDS at `169.254.169.254`; detects AWS / Azure / GCP via DMI (override with `CARGOWALL_CLOUD_PROVIDER=aws\|azure\|gcp`, case-insensitive; unknown values are ignored and detection falls through to DMI / wireserver signals) and adds provider-specific allows: Azure wireserver + infra hostnames + `.internal.cloudapp.net`, AWS `.compute.internal` + `.ec2.internal`, GCP `.google.internal` |
| `--auto-allow-github-hosts` | `CARGOWALL_AUTO_ALLOW_GITHUB_HOSTS` | Allow GitHub service hosts + `ACTIONS_*` runtime URL discovery |
| `--auto-allow-gitlab-hosts` | `CARGOWALL_AUTO_ALLOW_GITLAB_HOSTS` | Allow GitLab service hosts + `CI_*` runtime URL discovery |
| `--step-attribution` | `CARGOWALL_STEP_ATTRIBUTION` | Tag processes and sockets with the workflow step that created them, and label audit events with it. Needs kernel BTF and a GitHub Actions runner (it follows the runner's `Runner.Worker`); implied by `--github-action` |
| `--container-egress` | `CARGOWALL_CONTAINER_EGRESS` | Root-cgroup egress hook: `off` (default), `observe` (correlate Docker containers and execs to workflow steps and report what the hook would block, blocking nothing) or `enforce` (authoritative for traffic with a local socket; the TC hook stays as the backstop). Needs `--step-attribution`; `--github-action` raises `off` to `observe` |
| `--tls-sni` | `CARGOWALL_TLS_SNI` | L7 destination identity, the name a flow presents (TLS SNI, HTTP `Host`, QUIC): `off` (default), `observe` (report the name, drop nothing), `enforce` (drop a flow whose name no rule allows on that IP) or `enforce-pinned` (also drop when the name never resolved to that destination). Needs `--container-egress`, and the enforce rungs need `--container-egress=enforce`. See [design-l7.md](./design-l7.md) |
| `--sudo-lockdown` | `CARGOWALL_SUDO_LOCKDOWN` | Restrict the job user's `sudo` to the commands `--sudo-allow-commands` names, so a job step can't use `sudo` to undo the firewall. A loaded policy that sets `sudoLockdown` replaces this flag and `--sudo-allow-commands` |
| `--sudo-allow-commands` | `CARGOWALL_SUDO_ALLOW_COMMANDS` | Comma-separated command paths `sudo` still runs under the lockdown (e.g. `/usr/bin/apt-get,/usr/bin/docker`) |
| `--sudo-lockdown-user` | `CARGOWALL_SUDO_LOCKDOWN_USER` | User whose `sudo` the lockdown restricts. Where a runner's `Runner.Worker` is visible, that is the user the worker runs as, and the flag can only name that user. With no worker, the default is the current user when cargowall isn't run as root, else a runner account (`runner`, `github` or `ci`) or `SUDO_USER`; when both of those exist and differ, name the user here |

When CargoWall is ready, it writes a `/tmp/cargowall-ready` sentinel. Use the `cargowall wait-ready` subcommand from your CI script to block until the firewall is up — it polls the sentinel and exits non-zero on timeout.

## OpenTelemetry export

If an OTLP endpoint is configured via the standard OpenTelemetry environment variables, `cargowall start` streams every network event (connections allowed/blocked/late-allowed, protocols blocked, DNS blocked, existing connections) to it as OTLP log records — one record per event, with OTel semantic-convention attributes (`destination.address`, `server.address`, `network.transport`, `process.pid`, …) plus `cargowall.*` attributes for the verdict, matched rule, and CNAME chain. No flags needed; export is on iff the endpoint variable is set, and works with or without `--audit-log`:

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer%20<token>"
sudo --preserve-env=OTEL_EXPORTER_OTLP_ENDPOINT,OTEL_EXPORTER_OTLP_HEADERS \
  cargowall start --config /etc/cargowall/config.json --dns-upstream 8.8.8.8:53
```

Name the variables rather than using `sudo -E`: `sudo-rs`, the default `sudo` from Ubuntu 26.04, ignores `-E`, and cargowall would start with none of them. Every variable you set from the list below has to appear in `--preserve-env`, not only the two this example exports; one left off is dropped without an error.

Supported variables (per the [OTLP exporter spec](https://opentelemetry.io/docs/specs/otel/protocol/exporter/)): `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`, `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_TIMEOUT`, `OTEL_EXPORTER_OTLP_COMPRESSION` (`gzip`), `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`, and their `_LOGS_`-specific variants. Only the `http/protobuf` transport is supported — `OTEL_EXPORTER_OTLP_PROTOCOL=grpc` disables export with a warning (the firewall itself is unaffected).

**Note**: under a deny-by-default policy, the collector endpoint itself must be allowed in your rules, or the exporter's own traffic will be blocked. Delivery is best-effort — events are batched, retried on transient errors, and dropped (with a logged count) rather than ever blocking packet processing.

## GitLab CI

GitLab SaaS Linux runners give your job root inside a privileged Docker container, which is enough for eBPF. SaaS shared runners run a 5.15 kernel, which predates the TCX hook — CargoWall detects this and attaches its egress filter through the legacy `clsact` path automatically, so `cargowall start --gitlab-ci` works on SaaS runners as-is. Self-hosted runners on a 6.6+ kernel use the faster TCX attach.

```yaml
variables:
  CARGOWALL_VERSION: v1.3.0

build:
  tags: [self-hosted-linux]   # or remove for SaaS shared runners (clsact fallback)
  before_script:
    - curl -fsSL -o /usr/local/bin/cargowall https://github.com/code-cargo/cargowall/releases/download/${CARGOWALL_VERSION}/cargowall-linux-amd64
    - chmod +x /usr/local/bin/cargowall
    - mkdir -p /etc/cargowall
    - |
      cat > /etc/cargowall/config.json <<'EOF'
      {
        "defaultAction": "deny",
        "rules": [
          {"type":"hostname","value":"gitlab.com","ports":[{"port":443,"protocol":"tcp"}],"action":"allow"},
          {"type":"hostname","value":"registry.npmjs.org","ports":[{"port":443,"protocol":"tcp"}],"action":"allow"},
          {"type":"cidr","value":"8.8.8.8/32","ports":[{"port":53,"protocol":"udp"}],"action":"allow"}
        ]
      }
      EOF
    - cargowall start --gitlab-ci --audit-mode --audit-log /tmp/cargowall.ndjson --pidfile /tmp/cargowall.pid --dns-upstream 8.8.8.8:53 &
    - cargowall wait-ready --timeout 30s
  script:
    - npm ci
    - npm run build
  after_script:
    - cargowall stop --pidfile /tmp/cargowall.pid
  artifacts:
    when: always
    paths:
      - /tmp/cargowall.ndjson
```

`--gitlab-ci` bundles the DNS redirect, Docker DNS interception, query filtering, cache pre-population, cloud metadata auto-allow, and GitLab host auto-allow. To use just a subset, pass the orthogonal flags individually (see the flag table above).

**Tip**: `CARGOWALL_PIDFILE` is read by both `start` and `stop`. Setting it once as a CI variable lets both invocations agree on the path without repeating `--pidfile` in every step.

## Audit-then-enforce

Start in audit mode, collect a few runs of NDJSON logs, then promote to enforce by removing `--audit-mode`:

```bash
sudo cargowall start \
  --config /etc/cargowall/config.json \
  --dns-upstream 8.8.8.8:53 \
  --audit-mode \
  --audit-log /var/log/cargowall.ndjson
```

## What's not in the standalone path

The orthogonal flags above cover most of what the GitHub Action wraps the binary with. The remaining Action-only piece is:

* Post-run audit summary correlating events with workflow step timings (the `cargowall summary` subcommand can run standalone too, but the GitHub-step JSON it expects is GH-specific)

If you want a richer wrapper for another CI platform, the implementation lives in [`cmd/`](./cmd/) and most pieces are individually reusable.

---

# CodeCargo Platform

Sign up for the [CodeCargo platform](https://www.codecargo.com) for enterprise features like:

* **Centralized policy management** — create, assign, and inherit CargoWall policies from a dashboard without touching workflow files
* **Organization-wide policies** with hierarchical overrides at the repo, workflow, and job level
* Role-based access control
* CI/CD governance and workflow run retention
* AI-powered capabilities including Multi-repo AI Editor, Self-service, AI Service Catalog, and Actions Insights

---

# Documentation

Full documentation:

[https://docs.codecargo.com/concepts/cargowall](https://docs.codecargo.com/concepts/cargowall)

---

# When Should You Use CargoWall?

CargoWall is especially valuable if you:

* rely on **third-party GitHub Actions**
* run CI/CD in **regulated environments**
* need **SOC2 / FedRAMP evidence for pipeline controls**
* want to prevent **CI/CD supply chain attacks**
* want visibility into **network activity during builds**

---

# Built With

* [Go](https://go.dev/)
* [cilium/ebpf](https://github.com/cilium/ebpf) — eBPF program loading and map management
* [miekg/dns](https://github.com/miekg/dns) — DNS proxy for runtime hostname resolution

---

# Security

If you discover a vulnerability, please report it responsibly.

See [`SECURITY.md`](SECURITY.md) for details.

---

# License

Apache 2.0

---

# Links

GitHub Action
[https://github.com/code-cargo/cargowall-action](https://github.com/code-cargo/cargowall-action)

Documentation
[https://docs.codecargo.com/concepts/cargowall](https://docs.codecargo.com/concepts/cargowall)

CodeCargo
[https://codecargo.com](https://codecargo.com)

---

