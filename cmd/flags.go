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

package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/alecthomas/kong"

	cargowallv1pb "github.com/code-cargo/cargowall/pb/cargowall/v1"
	"github.com/code-cargo/cargowall/pkg/events"
)

type Globals struct {
	Version VersionFlag `name:"version" help:"Print version information and quit"`
	Debug   bool        `name:"debug" help:"Enable debug mode"`
}

type VersionFlag string

func (v VersionFlag) Decode(ctx *kong.DecodeContext) error { return nil }

func (v VersionFlag) IsBool() bool { return true }

func (v VersionFlag) BeforeApply(app *kong.Kong, vars kong.Vars) error {
	fmt.Println(vars["version"])
	app.Exit(0)
	return nil
}

type StartHooks struct {
	Ready      func() error
	LoadPolicy func(ctx context.Context, cmd *StartCmd) (*cargowallv1pb.CargoWallPolicy, events.StateMachineClient, func(), error)
	InitLogger func(ctx context.Context, version string, debug bool) (slog.Handler, func(context.Context) error, error)
}

type ExecuteFn func(cmd *StartCmd, hooks *StartHooks) error

type StartCmd struct {
	Execute        ExecuteFn                   `kong:"-"`
	Logger         *slog.Logger                `kong:"-"`
	LoggerShutdown func(context.Context) error `kong:"-"`
	Version        string                      `kong:"-"` // Version passed from main
	Hooks          *StartHooks                 `kong:"-"`

	// policyLockdown is set during config load when --api-failure-mode=fail
	// could not retrieve the policy: the firewall attaches with the deny-all
	// bootstrap config (env/file fallback skipped) and the ready sentinel is
	// withheld so the action fails the job with the failure sentinel's
	// reason. Unexported: internal state, not a flag.
	policyLockdown bool
	// refusedPosture names what startup refused: the fail-closed posture
	// whose loss failed it, set by postureLedger.lose, or a local
	// configuration that didn't load (refusedConfig). StartCargoWall puts it in the
	// failure sentinel and the exit status (see exitRefused). Unexported:
	// internal state, not a flag.
	refusedPosture string
	// refusedLate names the fail-closed posture lost after startup, set by
	// postureLedger.loseLate: the failure sentinel names it when the loss
	// is decided, and the exit status at shutdown is exitRefused.
	refusedLate string

	// Configuration
	Config    string `help:"Path to configuration file (default /etc/cargowall/config.json). Whenever it is the configuration that applies, a file named here must be there, and a file here or at the default path that doesn't load refuses startup. In CI mode, naming a file here beside the environment configuration (CARGOWALL_DEFAULT_ACTION and the rest) refuses startup too" env:"CARGOWALL_CONFIG"`
	Interface string `help:"Network interface to attach to (auto-detect if empty)" env:"CARGOWALL_INTERFACE"`

	Token  string `help:"Bearer token for the policy fetch from --api-url, which only a CI preset makes: in CI, the job's OIDC token. Give it in the environment rather than as a flag; sudo passes the variable on only when --preserve-env names it" env:"CODECARGO_AUTH_TOKEN"`
	ApiUrl string `help:"CodeCargo API URL to fetch policy from" name:"api-url" env:"CARGOWALL_API_URL"`
	JobKey string `help:"CI job key for job-level policy resolution" name:"job-key" env:"CARGOWALL_JOB_KEY"`

	// ApiFailureMode acts only on genuine retrieval failures
	// (transport/server/malformed) — an authoritative "not onboarded" 404 or
	// a token misconfiguration never changes posture, so the default api-url
	// being attempted on every run can't disable enforcement for users
	// without a CodeCargo account. The default must stay "local" (today's
	// behavior) so the flag is inert when unset.
	//
	// "fail" deliberately keeps the process ALIVE in a deny-all lockdown
	// rather than aborting: an aborted binary can only signal failure and
	// hope the watcher reacts, and its worst case (watcher missing or
	// outdated) is an unprotected build. A live lockdown's worst case is an
	// over-blocked build — the correct failure direction — and shutdown
	// always runs the full teardown path. Lockdown is deny-all for the
	// build's traffic, but the CI infrastructure auto-allows (GitHub/GitLab
	// hosts, cloud metadata, the CodeCargo API) stay active — the runner
	// must keep functioning to report the failure.
	// Validated in AfterApply rather than with kong's enum: an env-bound
	// enum rejects a set-but-EMPTY value (the `env: X: ${{ inputs.y }}`
	// shape with an unset input) instead of falling back to the default,
	// and a parse failure means the process never starts — no sentinel, no
	// posture, just a generic wait-ready timeout.
	ApiFailureMode string `help:"Posture when the policy cannot be retrieved from the CodeCargo API: audit (downgrade to audit mode), local (use env/file config as-is), fail (lock down to deny-all and signal failure)" name:"api-failure-mode" default:"local" env:"CARGOWALL_API_FAILURE_MODE"`

	// Runtime options
	DisableDNSTracking bool   `help:"Disable DNS tracking and hostname resolution" default:"false"`
	DNSUpstream        string `help:"Upstream DNS server to forward queries to" required:"" env:"CARGOWALL_DNS_UPSTREAM"`

	// CI presets — bundles the orthogonal flags below with sensible defaults
	// for the named CI environment.
	GithubAction bool `help:"Run in GitHub Actions mode (preset: enables DNS redirect, Docker DNS interception, query filtering, cache pre-population, cloud metadata auto-allow, GitHub hosts auto-allow and step attribution, and raises --container-egress from off to observe)" default:"false" env:"CARGOWALL_GITHUB_ACTION"`
	GitlabCI     bool `help:"Run in GitLab CI mode (preset: enables DNS redirect, Docker DNS interception, query filtering, cache pre-population, cloud metadata auto-allow, GitLab hosts auto-allow)" name:"gitlab-ci" default:"false" env:"CARGOWALL_GITLAB_CI"`

	// Orthogonal CI plumbing flags — usable on any CI system (or standalone).
	// Each is also implied by a CI preset above.
	DNSRedirect            bool `help:"Redirect outbound DNS (UDP+TCP/53) to the local proxy at 127.0.0.1:53, and IPv6 DNS to [::1]:53, and, with --docker-dns-interception, container DNS arriving on a docker bridge to the proxy's container listeners. Installed as the nftables table inet cargowall (ip cargowall, IPv4 only, when the proxy cannot listen on [::1]:53 or the kernel takes no inet table), with no iptables or nft binary needed; from kernel 5.12 the table is owned by this process and dies with it. Under an enforcing policy, failing to install it fails startup. Formerly --dns-redirect-iptables, still accepted" default:"false" aliases:"dns-redirect-iptables" env:"CARGOWALL_DNS_REDIRECT,CARGOWALL_DNS_REDIRECT_IPTABLES"`
	DockerDNSInterception  bool `help:"Listen for container DNS on addresses cargowall adds to lo (169.254.0.53, and fd97:d1fb:f215::53 with IPv6), rewrite /etc/docker/daemon.json so containers use the proxy, and restart the Docker daemon (the rewrite and restart are skipped for a daemon in another container)" default:"false" env:"CARGOWALL_DOCKER_DNS_INTERCEPTION"`
	DNSQueryFiltering      bool `help:"Filter DNS queries against the firewall policy (blocks DNS tunneling)" default:"false" env:"CARGOWALL_DNS_QUERY_FILTERING"`
	PrepopulateDNSCache    bool `help:"Pre-populate the BPF allowlist from the systemd-resolved cache and reverse-DNS existing connections at startup" default:"false" env:"CARGOWALL_PREPOPULATE_DNS_CACHE"`
	AutoAllowCloudMetadata bool `help:"Auto-allow cloud metadata endpoints (AWS / Azure / GCP, auto-detected; override with CARGOWALL_CLOUD_PROVIDER=aws|azure|gcp)" default:"false" env:"CARGOWALL_AUTO_ALLOW_CLOUD_METADATA"`
	AutoAllowGitHubHosts   bool `help:"Auto-allow GitHub service hostnames (github.com, *.githubusercontent.com, etc.) and discover ACTIONS_* runtime URLs. Accepted only as --auto-allow-git-hub-hosts before 2.0.0, a spelling that still works" name:"auto-allow-github-hosts" default:"false" aliases:"auto-allow-git-hub-hosts" env:"CARGOWALL_AUTO_ALLOW_GITHUB_HOSTS"`
	AutoAllowGitlabHosts   bool `help:"Auto-allow GitLab service hostnames (gitlab.com, registry.gitlab.com, etc.) and discover CI_* runtime URLs" default:"false" env:"CARGOWALL_AUTO_ALLOW_GITLAB_HOSTS"`

	// Step attribution (GitHub Actions per-step audit)
	StepAttribution bool   `help:"Tag processes and sockets with the workflow step that created them and label audit events with a step ordinal (needs kernel BTF; implied by --github-action)" default:"false" env:"CARGOWALL_STEP_ATTRIBUTION"`
	StepOrdinalBase uint32 `help:"Base for step ordinal numbering; ordinals are opaque per-step-subtree IDs correlated to plan steps via step_boundary cmdlines, not by position" default:"1" env:"CARGOWALL_STEP_ORDINAL_BASE"`
	RunnerWorkerPID int    `help:"PID of the Runner.Worker process (0 = auto-discover by process name)" default:"0" env:"CARGOWALL_RUNNER_WORKER_PID"`

	// The root-cgroup egress hook (issue #106) and the L7 identity layer that
	// rides it are each ONE flag naming a posture, not a pile of booleans
	// implying one. Both are ladders — every rung strictly contains the one
	// below — and a boolean per rung makes the illegal rungs (enforce without
	// the feature, pinning without enforcement) representable, so they have to
	// be rejected by hand in Validate. An enum makes them unspellable.
	ContainerEgress string `help:"Root-cgroup egress hook posture: off, observe (correlate Docker containers/execs to workflow steps and report what the hook would block, blocking nothing), enforce (authoritative for traffic with a local socket, pre-NAT and in socket context; TC egress remains the backstop). Requires --step-attribution; --github-action implies observe" name:"container-egress" default:"off" env:"CARGOWALL_CONTAINER_EGRESS"`
	BPFStats        bool   `help:"Collect kernel BPF runtime statistics and log per-program overhead at shutdown (small global cost while enabled)" name:"bpf-stats" default:"false" env:"CARGOWALL_BPF_STATS"`

	// L7 (TLS SNI / HTTP Host / QUIC): pins WHICH hostname a flow to a shared
	// CDN/edge IP may reach, closing the hole where allowing one hostname's
	// edge IP allows every tenant behind it.
	//
	// enforce-pinned is a rung rather than a modifier because pinning below
	// enforcement means nothing: the per-IP binding's would-deny rate is
	// ALREADY measured at every rung (reported as l7_would_block with reason
	// name_not_at_ip), so the only thing the top rung adds is turning those
	// measurements into drops.
	TLSSNI string `help:"L7 destination-identity posture: off, observe (parse the SNI/Host/QUIC name and report it, never dropping), enforce (drop flows whose name no rule allows on that IP), enforce-pinned (also drop when the name never resolved to THIS destination). Requires --container-egress, and enforce rungs require --container-egress=enforce" name:"tls-sni" default:"off" env:"CARGOWALL_TLS_SNI"`

	// Sudo lockdown (CI security hardening)
	SudoLockdown      bool   `help:"Enable sudo lockdown to prevent firewall bypass" default:"false" env:"CARGOWALL_SUDO_LOCKDOWN"`
	SudoAllowCommands string `help:"Comma-separated list of command paths to allow via sudo when lockdown is enabled (e.g. /usr/bin/apt-get,/usr/bin/docker)" default:"" env:"CARGOWALL_SUDO_ALLOW_COMMANDS"`
	SudoLockdownUser  string `help:"User whose sudo the lockdown restricts: by default the user the runner's Runner.Worker runs as, which this must name when a worker is visible" default:"" env:"CARGOWALL_SUDO_LOCKDOWN_USER"`

	// Audit mode and logging. AuditMode is only the CLI seed: at startup it
	// is copied into config.Manager, which is the single source of truth
	// for the run's effective posture from then on (policy sources may
	// override it). Nothing should read this field after config load.
	AuditMode bool   `help:"Monitor and log connections without blocking (audit only)" default:"false" env:"CARGOWALL_AUDIT_MODE"`
	AuditLog  string `help:"Path to write JSON audit log for step correlation" env:"CARGOWALL_AUDIT_LOG"`

	// Pre-existing connection handling
	AllowExistingConnections bool `help:"Allow pre-existing TCP/UDP connections at startup (scans /proc/net/{tcp,udp}{,6}, re-scans just before enforcement; rule-matched peers use rule ports, unidentified peers are allowed only on their observed ports)" default:"false" env:"CARGOWALL_ALLOW_EXISTING_CONNECTIONS"`

	// Pidfile pairs with the `cargowall stop` subcommand. Backgrounding is
	// delegated to the shell (`cargowall start --pidfile X &`) — true Unix
	// daemonization isn't worth the Go runtime complexity for CI use.
	Pidfile string `help:"Write the cargowall process pid to this file (used with 'cargowall stop')" default:"" env:"CARGOWALL_PIDFILE"`

	// ReadyFile path is shared with `cargowall wait-ready` via the same
	// default and env var, so the two subcommands always agree.
	ReadyFile string `help:"Path to write the readiness sentinel file" default:"/tmp/cargowall-ready" env:"CARGOWALL_READY_FILE"`

	// FailureFile mirrors ReadyFile: when --api-failure-mode=fail enters
	// policy lockdown the binary writes a human-readable reason here (and
	// withholds the ready sentinel) so the action's wait loop can fail the
	// job fast with that reason instead of timing out — under
	// --sudo-lockdown, process state is deliberately unobservable to the
	// action, so the sentinel pair is the only signal it gets. The sentinel
	// signals the DECISION to lock down, published early for fail-fast;
	// deny-all enforcement engages when the TC program attaches shortly
	// after (see the write site in handlePolicyFetchFailure).
	FailureFile string `help:"Path to write the failure sentinel file when --api-failure-mode=fail enters policy lockdown" default:"/tmp/cargowall-failed" env:"CARGOWALL_FAILURE_FILE"`
}

// CIMode is the active CI integration mode, derived from which preset flag
// was passed. Drives log labels and which auto-allow defaults are applied.
type CIMode string

const (
	CIModeNone         CIMode = ""
	CIModeGithubAction CIMode = "github_action"
	CIModeGitlabCI     CIMode = "gitlab_ci"
)

// CIMode returns the active CI integration mode for this start invocation.
// GitHub Actions takes precedence if both presets are set (shouldn't happen).
func (c *StartCmd) CIMode() CIMode {
	if c.GithubAction {
		return CIModeGithubAction
	}
	if c.GitlabCI {
		return CIModeGitlabCI
	}
	return CIModeNone
}

// AfterApply expands the active CI preset into the orthogonal flags it
// implies. `--github-action` and `--gitlab-ci` are conveniences that turn
// on the underlying plumbing flags so users don't have to enumerate each
// one. The presets are mutually exclusive — if both are set, CIMode()'s
// precedence rule (GitHub wins) is the single source of truth.
func (c *StartCmd) AfterApply() error {
	switch c.CIMode() {
	case CIModeGithubAction:
		c.applyCIPreset(CIModeGithubAction)
	case CIModeGitlabCI:
		c.applyCIPreset(CIModeGitlabCI)
	}
	// An empty value (unset env var, or one set from an unset CI input)
	// means "not configured" — take the default rather than refusing to
	// start.
	if c.ApiFailureMode == "" {
		c.ApiFailureMode = ApiFailureModeLocal
	}
	switch c.ApiFailureMode {
	case ApiFailureModeLocal, ApiFailureModeAudit, ApiFailureModeFail:
	default:
		return fmt.Errorf("--api-failure-mode must be one of %q, %q, %q (got %q)",
			ApiFailureModeAudit, ApiFailureModeLocal, ApiFailureModeFail, c.ApiFailureMode)
	}
	// A loopback upstream under the DNS redirect is a loop, not a
	// configuration. Whatever listens there (systemd-resolved's stub, a
	// caching forwarder) sends its own upstream queries from a socket that
	// does not carry the proxy's mark, so the OUTPUT redirect DNATs them back
	// into the proxy, which forwards them to the loopback resolver again
	// until it runs out of concurrent queries and DNS for the whole job is
	// wedged. Refused here rather than discovered as a readiness timeout.
	if c.DNSRedirect && !c.DisableDNSTracking && loopbackUpstream(c.DNSUpstream) {
		return fmt.Errorf("--dns-upstream %s is a loopback resolver, which --dns-redirect would loop "+
			"(its own upstream queries are redirected back into the proxy); pass the resolver it forwards to instead",
			c.DNSUpstream)
	}
	// Refuse rather than silently downgrade: an operator who asked for
	// enforcement believes pre-NAT/loopback/bridge egress is policed, and a
	// run that quietly dropped that request is indistinguishable from one
	// that honored it. Both prerequisites are checked — container
	// attribution AND the step attribution it rides on — because either
	// being absent statically guarantees newContainerAttribution returns
	// nil and the requested posture evaporates. (Runs after preset
	// expansion, so --github-action — which implies both — satisfies the
	// requirement.) Step attribution can still fail at RUNTIME (no kernel
	// BTF, no Runner.Worker); under an enforce rung and an enforcing policy
	// that fails startup too (postureLedger.lose), otherwise it warns.
	// A zero value is the unset flag, not a bad one: Kong fills the default
	// when it parses, but a StartCmd built in code (tests, embedders) reaches
	// here with "" and must mean off rather than fail validation.
	if c.ContainerEgress == "" {
		c.ContainerEgress = ContainerEgressOff
	}
	if c.TLSSNI == "" {
		c.TLSSNI = TLSSNIOff
	}
	egress := rung(containerEgressRungs, c.ContainerEgress)
	if egress < 0 {
		return fmt.Errorf("--container-egress must be one of %s, got %q",
			strings.Join(containerEgressRungs, ", "), c.ContainerEgress)
	}
	sni := rung(tlsSNIRungs, c.TLSSNI)
	if sni < 0 {
		return fmt.Errorf("--tls-sni must be one of %s, got %q",
			strings.Join(tlsSNIRungs, ", "), c.TLSSNI)
	}
	// What remains are genuine CROSS-feature dependencies — one subsystem
	// needing another to be live — not rungs of the same ladder. Each is
	// load-bearing: without step tags the observer's ordinals would always be
	// zero (newContainerAttribution returns nil), and L7 rides the cgroup
	// hook's program, so it cannot adjudicate a packet that hook never sees.
	// (Runs after preset expansion, so --github-action satisfies the step
	// requirement.) Step attribution can still fail at RUNTIME (no kernel BTF,
	// no Runner.Worker); under an enforce rung and an enforcing policy that
	// fails startup too (postureLedger.lose), otherwise it warns.
	if egress > 0 && !c.StepAttribution {
		return fmt.Errorf("--container-egress=%s requires --step-attribution "+
			"(container attribution rides on step attribution)", c.ContainerEgress)
	}
	if sni > 0 && egress == 0 {
		return fmt.Errorf("--tls-sni=%s requires --container-egress "+
			"(L7 rides the cgroup egress hook)", c.TLSSNI)
	}
	// L7 can only ever narrow a pass into a drop, so dropping on the L7
	// identity means nothing while the hook it rides is still passing
	// everything it would have blocked.
	if sni >= rung(tlsSNIRungs, TLSSNIEnforce) && c.ContainerEgress != ContainerEgressEnforce {
		return fmt.Errorf("--tls-sni=%s requires --container-egress=enforce", c.TLSSNI)
	}
	return nil
}

// loopbackUpstream reports whether a --dns-upstream value ("host:port", or a
// bare host) names a loopback resolver: anything in 127.0.0.0/8, ::1, an
// IPv4-mapped loopback, localhost, or the unspecified address in any
// spelling, which the kernel routes to the local host. A hostname that is
// not an address is not judged here.
func loopbackUpstream(upstream string) bool {
	host, _, err := net.SplitHostPort(upstream)
	if err != nil {
		host = strings.Trim(upstream, "[]")
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsUnspecified()
}

// --container-egress values, in ascending strictness. The root-cgroup hook has
// a third kernel rung below these (ORIGIN_MODE_OBSERVE: record origins, compute
// no verdict) which is the boot-time inert posture only — nothing raises the
// hook TO it, so it is deliberately not spellable here.
const (
	ContainerEgressOff     = "off"
	ContainerEgressObserve = "observe"
	ContainerEgressEnforce = "enforce"
)

// --tls-sni values, in ascending strictness.
const (
	TLSSNIOff           = "off"
	TLSSNIObserve       = "observe"
	TLSSNIEnforce       = "enforce"
	TLSSNIEnforcePinned = "enforce-pinned"
)

// containerEgressRungs and tlsSNIRungs order each ladder so validation can ask
// "at least this strict" instead of enumerating combinations. An unknown value
// is rung -1 and never satisfies a floor.
var (
	containerEgressRungs = []string{ContainerEgressOff, ContainerEgressObserve, ContainerEgressEnforce}
	tlsSNIRungs          = []string{TLSSNIOff, TLSSNIObserve, TLSSNIEnforce, TLSSNIEnforcePinned}
)

func rung(ladder []string, v string) int {
	for i, s := range ladder {
		if s == v {
			return i
		}
	}
	return -1
}

// --api-failure-mode values.
const (
	// ApiFailureModeLocal keeps today's behavior: env/file config as-is.
	ApiFailureModeLocal = "local"
	// ApiFailureModeAudit downgrades the run to audit mode.
	ApiFailureModeAudit = "audit"
	// ApiFailureModeFail enters deny-all policy lockdown.
	ApiFailureModeFail = "fail"
)

// applyCIPreset turns on the plumbing flags shared by both CI presets, then
// sets the host auto-allow flag specific to the named CI.
func (c *StartCmd) applyCIPreset(mode CIMode) {
	// Implied although losing it fails startup under an enforcing policy,
	// unlike the optional enforce rungs below: the redirect is not a layer
	// on top of the policy but what lets its hostname rules work at all.
	// Without it an enforcing run blocks the hostnames it allows, on bare
	// IPs, and that reads as a policy gap rather than a broken capture.
	c.DNSRedirect = true
	c.DockerDNSInterception = true
	c.DNSQueryFiltering = true
	c.PrepopulateDNSCache = true
	c.AutoAllowCloudMetadata = true
	switch mode {
	case CIModeGithubAction:
		c.AutoAllowGitHubHosts = true
		// Per-step attribution is GitHub-only: it keys off the Runner.Worker
		// process. Not an enforcement layer: when the worker or kernel BTF is
		// missing it warns, and the layers riding it report their own loss.
		c.StepAttribution = true
		// The cgroup egress hook rides on step attribution. The implied rung
		// is observe because losing observe stays non-fatal (warned and
		// listed in the summary); losing enforce fails startup under an
		// enforcing policy, so enforce is never implied. Never lowers a posture the operator asked for
		// explicitly.
		if rung(containerEgressRungs, c.ContainerEgress) < rung(containerEgressRungs, ContainerEgressObserve) {
			c.ContainerEgress = ContainerEgressObserve
		}
	case CIModeGitlabCI:
		c.AutoAllowGitlabHosts = true
	}
}

func defaultLogger(debug bool) *slog.Logger {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

func (c *StartCmd) Run(globals *Globals) error {
	// GithubAction-only by design: the handler emits GitHub-specific
	// `::error::` / `::warning::` workflow commands. GitLab CI has no
	// equivalent log-formatting protocol, so --gitlab-ci falls through to
	// the default JSON logger.
	if c.GithubAction {
		c.Logger = slog.New(NewGitHubActionsHandler(globals.Debug))
	} else {
		c.Logger = defaultLogger(globals.Debug)
	}
	slog.SetDefault(c.Logger)

	defaultLog := c.Logger
	if c.Hooks != nil && c.Hooks.InitLogger != nil {
		// Use a timeout context only for initialization to prevent hanging
		initCtx, initCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer initCancel()

		handler, shutdown, err := c.Hooks.InitLogger(initCtx, c.Version, globals.Debug)
		if err != nil {
			slog.Warn("failed to initialize logger via hook", "error", err)
		} else if handler == nil {
			slog.Warn("InitLogger hook returned nil handler")
		} else {
			inner := &atomic.Pointer[slog.Handler]{}
			inner.Store(&handler)
			sh := &swappableHandler{inner: inner}
			c.Logger = slog.New(sh)
			slog.SetDefault(c.Logger)
			defaultHandler := defaultLog.Handler()
			c.LoggerShutdown = func(ctx context.Context) error {
				// Swap first so concurrent goroutines log safely
				// while the old handler is being shutdown.
				sh.inner.Store(&defaultHandler)
				if shutdown != nil {
					return shutdown(ctx)
				}
				return nil
			}
		}
	}

	return c.Execute(c, c.Hooks)
}

type CLI struct {
	Globals
	Start     StartCmd     `cmd:"" help:"Start the Cargowall eBPF firewall"`
	Summary   SummaryCmd   `cmd:"" help:"Generate audit summary correlating events with GitHub Actions steps"`
	WaitReady WaitReadyCmd `cmd:"" name:"wait-ready" help:"Block until the cargowall ready sentinel appears"`
	Stop      StopCmd      `cmd:"" help:"Send SIGTERM to a backgrounded cargowall process and wait for it to exit"`
}
