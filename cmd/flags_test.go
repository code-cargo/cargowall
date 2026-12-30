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
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/alecthomas/kong"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func noopExecute(_ *StartCmd, _ *StartHooks) error { return nil }

func saveSlogDefault(t *testing.T) {
	t.Helper()
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
}

// innerHandler extracts the inner handler from a swappableHandler-backed logger.
func innerHandler(t *testing.T, logger *slog.Logger) slog.Handler {
	t.Helper()
	sh, ok := logger.Handler().(*swappableHandler)
	require.True(t, ok, "expected *swappableHandler, got %T", logger.Handler())
	return *sh.inner.Load()
}

func testTextHandler() slog.Handler {
	return slog.NewTextHandler(io.Discard, nil)
}

// --- Run: default logger (no hooks) ---

func TestStartCmd_Run_DefaultLogger(t *testing.T) {
	saveSlogDefault(t)
	cmd := &StartCmd{Execute: noopExecute}
	err := cmd.Run(&Globals{})
	require.NoError(t, err)
	require.NotNil(t, cmd.Logger)
	_, ok := cmd.Logger.Handler().(*slog.JSONHandler)
	assert.True(t, ok, "expected *slog.JSONHandler, got %T", cmd.Logger.Handler())
	assert.Nil(t, cmd.LoggerShutdown)
}

func TestStartCmd_Run_DefaultLoggerDebug(t *testing.T) {
	saveSlogDefault(t)
	cmd := &StartCmd{Execute: noopExecute}
	err := cmd.Run(&Globals{Debug: true})
	require.NoError(t, err)
	assert.True(t, cmd.Logger.Enabled(context.Background(), slog.LevelDebug))
}

func TestStartCmd_Run_GithubActionLogger(t *testing.T) {
	saveSlogDefault(t)
	cmd := &StartCmd{Execute: noopExecute, GithubAction: true}
	err := cmd.Run(&Globals{})
	require.NoError(t, err)
	_, ok := cmd.Logger.Handler().(*GitHubActionsHandler)
	assert.True(t, ok, "expected *GitHubActionsHandler, got %T", cmd.Logger.Handler())
	assert.Nil(t, cmd.LoggerShutdown)
}

// --- Run: InitLogger hook ---

func TestStartCmd_Run_InitLoggerHookSetsLogger(t *testing.T) {
	saveSlogDefault(t)
	hooks := &StartHooks{
		InitLogger: func(_ context.Context, _ string, _ bool) (slog.Handler, func(context.Context) error, error) {
			return testTextHandler(), func(context.Context) error { return nil }, nil
		},
	}
	cmd := &StartCmd{Execute: noopExecute, Hooks: hooks}
	err := cmd.Run(&Globals{})
	require.NoError(t, err)
	_, ok := innerHandler(t, cmd.Logger).(*slog.TextHandler)
	assert.True(t, ok, "expected inner *slog.TextHandler, got %T", innerHandler(t, cmd.Logger))
	assert.NotNil(t, cmd.LoggerShutdown)
}

func TestStartCmd_Run_InitLoggerHookError(t *testing.T) {
	saveSlogDefault(t)
	hooks := &StartHooks{
		InitLogger: func(_ context.Context, _ string, _ bool) (slog.Handler, func(context.Context) error, error) {
			return nil, nil, fmt.Errorf("connection refused")
		},
	}
	cmd := &StartCmd{Execute: noopExecute, Hooks: hooks}
	err := cmd.Run(&Globals{})
	require.NoError(t, err, "InitLogger error is warned, not fatal")
	_, ok := cmd.Logger.Handler().(*slog.JSONHandler)
	assert.True(t, ok, "logger should remain the default JSON logger")
	assert.Nil(t, cmd.LoggerShutdown)
}

func TestStartCmd_Run_InitLoggerHookWithGithubAction(t *testing.T) {
	saveSlogDefault(t)
	hooks := &StartHooks{
		InitLogger: func(_ context.Context, _ string, _ bool) (slog.Handler, func(context.Context) error, error) {
			return testTextHandler(), func(context.Context) error { return nil }, nil
		},
	}
	cmd := &StartCmd{Execute: noopExecute, Hooks: hooks, GithubAction: true}
	err := cmd.Run(&Globals{})
	require.NoError(t, err)
	_, ok := innerHandler(t, cmd.Logger).(*slog.TextHandler)
	assert.True(t, ok, "InitLogger hook should override GithubAction logger")
	assert.NotNil(t, cmd.LoggerShutdown)
}

// --- Run: Execute/hooks passthrough ---

func TestStartCmd_Run_ExecuteReceivesHooks(t *testing.T) {
	saveSlogDefault(t)
	readyHook := func() error { return nil }
	hooks := &StartHooks{Ready: readyHook}
	var receivedHooks *StartHooks
	cmd := &StartCmd{
		Execute: func(_ *StartCmd, h *StartHooks) error {
			receivedHooks = h
			return nil
		},
		Hooks: hooks,
	}
	err := cmd.Run(&Globals{})
	require.NoError(t, err)
	assert.Same(t, hooks, receivedHooks)
	assert.NotNil(t, receivedHooks.Ready)
}

func TestStartCmd_Run_ExecuteError(t *testing.T) {
	saveSlogDefault(t)
	cmd := &StartCmd{
		Execute: func(_ *StartCmd, _ *StartHooks) error {
			return fmt.Errorf("execute failed")
		},
	}
	err := cmd.Run(&Globals{})
	assert.EqualError(t, err, "execute failed")
}

// --- LoggerShutdown behavior ---

func TestStartCmd_LoggerShutdown_CallsHookShutdown(t *testing.T) {
	saveSlogDefault(t)
	shutdownCalled := false
	hooks := &StartHooks{
		InitLogger: func(_ context.Context, _ string, _ bool) (slog.Handler, func(context.Context) error, error) {
			return testTextHandler(), func(context.Context) error {
				shutdownCalled = true
				return nil
			}, nil
		},
	}
	cmd := &StartCmd{Execute: noopExecute, Hooks: hooks}
	require.NoError(t, cmd.Run(&Globals{}))
	require.NotNil(t, cmd.LoggerShutdown)

	err := cmd.LoggerShutdown(context.Background())
	require.NoError(t, err)
	assert.True(t, shutdownCalled)
}

func TestStartCmd_LoggerShutdown_RestoresDefaultLogger(t *testing.T) {
	saveSlogDefault(t)
	hooks := &StartHooks{
		InitLogger: func(_ context.Context, _ string, _ bool) (slog.Handler, func(context.Context) error, error) {
			return testTextHandler(), func(context.Context) error { return nil }, nil
		},
	}
	cmd := &StartCmd{Execute: noopExecute, Hooks: hooks}
	require.NoError(t, cmd.Run(&Globals{}))

	// Before shutdown: inner handler is the hook's TextHandler
	_, isText := innerHandler(t, cmd.Logger).(*slog.TextHandler)
	require.True(t, isText)

	require.NoError(t, cmd.LoggerShutdown(context.Background()))

	// After shutdown: inner handler swapped to default JSONHandler
	_, isJSON := innerHandler(t, cmd.Logger).(*slog.JSONHandler)
	assert.True(t, isJSON, "expected inner *slog.JSONHandler after shutdown, got %T", innerHandler(t, cmd.Logger))
}

func TestStartCmd_LoggerShutdown_RestoresGithubActionLogger(t *testing.T) {
	saveSlogDefault(t)
	hooks := &StartHooks{
		InitLogger: func(_ context.Context, _ string, _ bool) (slog.Handler, func(context.Context) error, error) {
			return testTextHandler(), func(context.Context) error { return nil }, nil
		},
	}
	cmd := &StartCmd{Execute: noopExecute, Hooks: hooks, GithubAction: true}
	require.NoError(t, cmd.Run(&Globals{}))

	require.NoError(t, cmd.LoggerShutdown(context.Background()))

	_, isGHA := innerHandler(t, cmd.Logger).(*GitHubActionsHandler)
	assert.True(t, isGHA, "expected inner *GitHubActionsHandler after shutdown, got %T", innerHandler(t, cmd.Logger))
}

func TestStartCmd_LoggerShutdown_PropagatesError(t *testing.T) {
	saveSlogDefault(t)
	hooks := &StartHooks{
		InitLogger: func(_ context.Context, _ string, _ bool) (slog.Handler, func(context.Context) error, error) {
			return testTextHandler(), func(context.Context) error {
				return fmt.Errorf("flush failed")
			}, nil
		},
	}
	cmd := &StartCmd{Execute: noopExecute, Hooks: hooks}
	require.NoError(t, cmd.Run(&Globals{}))

	err := cmd.LoggerShutdown(context.Background())
	assert.EqualError(t, err, "flush failed")

	// Inner handler should still be restored despite the error
	_, isJSON := innerHandler(t, cmd.Logger).(*slog.JSONHandler)
	assert.True(t, isJSON, "inner handler should be restored even when shutdown returns an error")
}

func TestStartCmd_LoggerShutdown_NilShutdownFunc(t *testing.T) {
	saveSlogDefault(t)
	hooks := &StartHooks{
		InitLogger: func(_ context.Context, _ string, _ bool) (slog.Handler, func(context.Context) error, error) {
			return testTextHandler(), nil, nil
		},
	}
	cmd := &StartCmd{Execute: noopExecute, Hooks: hooks}
	require.NoError(t, cmd.Run(&Globals{}))
	require.NotNil(t, cmd.LoggerShutdown)

	// Should not panic
	err := cmd.LoggerShutdown(context.Background())
	require.NoError(t, err)

	_, isJSON := innerHandler(t, cmd.Logger).(*slog.JSONHandler)
	assert.True(t, isJSON, "handler should still be swapped to default")
}

func TestStartCmd_LoggerShutdown_SwapsBeforeCallingShutdown(t *testing.T) {
	saveSlogDefault(t)
	var handlerDuringShutdown slog.Handler
	cmd := &StartCmd{Execute: noopExecute}
	cmd.Hooks = &StartHooks{
		InitLogger: func(_ context.Context, _ string, _ bool) (slog.Handler, func(context.Context) error, error) {
			return testTextHandler(), func(_ context.Context) error {
				// Capture what the handler resolves to during shutdown
				handlerDuringShutdown = *cmd.Logger.Handler().(*swappableHandler).inner.Load()
				return nil
			}, nil
		},
	}
	require.NoError(t, cmd.Run(&Globals{}))

	require.NoError(t, cmd.LoggerShutdown(context.Background()))

	_, isJSON := handlerDuringShutdown.(*slog.JSONHandler)
	assert.True(t, isJSON, "handler should already be swapped to default when shutdown func runs")
}

// --- Edge cases ---

func TestStartCmd_Run_NilHooks(t *testing.T) {
	saveSlogDefault(t)
	cmd := &StartCmd{Execute: noopExecute, Hooks: nil}
	err := cmd.Run(&Globals{})
	require.NoError(t, err)
	assert.Nil(t, cmd.LoggerShutdown)
}

func TestStartCmd_Run_InitLoggerHookNilHandler(t *testing.T) {
	saveSlogDefault(t)
	hooks := &StartHooks{
		InitLogger: func(_ context.Context, _ string, _ bool) (slog.Handler, func(context.Context) error, error) {
			return nil, func(context.Context) error { return nil }, nil
		},
	}
	cmd := &StartCmd{Execute: noopExecute, Hooks: hooks}
	err := cmd.Run(&Globals{})
	require.NoError(t, err, "nil handler should be treated as a warning, not fatal")
	_, ok := cmd.Logger.Handler().(*slog.JSONHandler)
	assert.True(t, ok, "logger should remain the default JSON logger")
	assert.Nil(t, cmd.LoggerShutdown)
}

func TestStartCmd_Run_HooksWithNilInitLogger(t *testing.T) {
	saveSlogDefault(t)
	cmd := &StartCmd{Execute: noopExecute, Hooks: &StartHooks{}}
	err := cmd.Run(&Globals{})
	require.NoError(t, err)
	assert.Nil(t, cmd.LoggerShutdown)
	_, isJSON := cmd.Logger.Handler().(*slog.JSONHandler)
	assert.True(t, isJSON)
}

// --- AfterApply: CI preset expansion ---

func TestStartCmd_AfterApply_GithubActionExpandsOrthogonalFlags(t *testing.T) {
	cmd := &StartCmd{GithubAction: true}
	require.NoError(t, cmd.AfterApply())

	assert.True(t, cmd.DNSRedirect, "github-action should enable --dns-redirect")
	assert.True(t, cmd.DockerDNSInterception, "github-action should enable --docker-dns-interception")
	assert.True(t, cmd.DNSQueryFiltering, "github-action should enable --dns-query-filtering")
	assert.True(t, cmd.PrepopulateDNSCache, "github-action should enable --prepopulate-dns-cache")
	assert.True(t, cmd.AutoAllowCloudMetadata, "github-action should enable --auto-allow-cloud-metadata")
	assert.True(t, cmd.AutoAllowGitHubHosts, "github-action should enable --auto-allow-github-hosts")
	assert.False(t, cmd.AutoAllowGitlabHosts, "github-action must NOT enable --auto-allow-gitlab-hosts")
	assert.Equal(t, CIModeGithubAction, cmd.CIMode())
}

func TestStartCmd_AfterApply_GitlabCIExpandsOrthogonalFlags(t *testing.T) {
	cmd := &StartCmd{GitlabCI: true}
	require.NoError(t, cmd.AfterApply())

	assert.True(t, cmd.DNSRedirect, "gitlab-ci should enable --dns-redirect")
	assert.True(t, cmd.DockerDNSInterception, "gitlab-ci should enable --docker-dns-interception")
	assert.True(t, cmd.DNSQueryFiltering, "gitlab-ci should enable --dns-query-filtering")
	assert.True(t, cmd.PrepopulateDNSCache, "gitlab-ci should enable --prepopulate-dns-cache")
	assert.True(t, cmd.AutoAllowCloudMetadata, "gitlab-ci should enable --auto-allow-cloud-metadata")
	assert.True(t, cmd.AutoAllowGitlabHosts, "gitlab-ci should enable --auto-allow-gitlab-hosts")
	assert.False(t, cmd.AutoAllowGitHubHosts, "gitlab-ci must NOT enable --auto-allow-github-hosts")
	assert.Equal(t, CIModeGitlabCI, cmd.CIMode())
}

func TestStartCmd_AfterApply_NoPresetLeavesFlagsUnset(t *testing.T) {
	cmd := &StartCmd{}
	require.NoError(t, cmd.AfterApply())

	assert.False(t, cmd.DNSRedirect)
	assert.False(t, cmd.DockerDNSInterception)
	assert.False(t, cmd.DNSQueryFiltering)
	assert.False(t, cmd.PrepopulateDNSCache)
	assert.False(t, cmd.AutoAllowCloudMetadata)
	assert.False(t, cmd.AutoAllowGitHubHosts)
	assert.False(t, cmd.AutoAllowGitlabHosts)
	assert.Equal(t, CIModeNone, cmd.CIMode())
}

func TestStartCmd_AfterApply_OrthogonalFlagsPreservedWhenSetExplicitly(t *testing.T) {
	// User sets --dns-redirect alone (no preset). The flag should
	// stay set after AfterApply runs.
	cmd := &StartCmd{DNSRedirect: true}
	require.NoError(t, cmd.AfterApply())

	assert.True(t, cmd.DNSRedirect, "explicitly-set orthogonal flag should not be cleared")
	assert.False(t, cmd.DockerDNSInterception, "other flags should remain false without a preset")
	assert.Equal(t, CIModeNone, cmd.CIMode())
}

// Any loopback upstream loops under the redirect: the resolver there
// re-queries from an unmarked socket, which is DNAT'd back into the proxy.
// The unspecified address reaches the local host too, so it counts.
// Without the redirect (or with DNS tracking off, which disables it) a
// loopback upstream is fine, and a real resolver is fine either way.
func TestStartCmd_AfterApply_LoopbackUpstreamRefusedUnderRedirect(t *testing.T) {
	for _, upstream := range []string{
		"127.0.0.100:53", "127.0.0.53:53", "127.0.0.1:53", "[::1]:53", "[::ffff:127.0.0.1]:53", "localhost:53", "127.0.0.100",
		"0.0.0.0:53", "[::]:53", "[::ffff:0.0.0.0]:53", "0.0.0.0",
	} {
		cmd := &StartCmd{DNSRedirect: true, DNSUpstream: upstream}
		require.ErrorContains(t, cmd.AfterApply(), "is a loopback resolver", upstream)
	}
	cmd := &StartCmd{GithubAction: true, DNSUpstream: "127.0.0.100:53"}
	require.ErrorContains(t, cmd.AfterApply(), "is a loopback resolver", "the preset turns the redirect on")

	for _, cmd := range []*StartCmd{
		{DNSRedirect: true, DNSUpstream: "168.63.129.16:53"},
		{DNSRedirect: true, DNSUpstream: "[2001:4860:4860::8888]:53"},
		{DNSRedirect: true, DNSUpstream: "kube-dns.kube-system.svc:53"},
		{DNSUpstream: "127.0.0.100:53"},
		{DNSRedirect: true, DisableDNSTracking: true, DNSUpstream: "127.0.0.100:53"},
	} {
		require.NoError(t, cmd.AfterApply(), "%+v", *cmd)
	}
}

// An enforcement posture must never be silently discarded: without the step
// attribution the hook rides on there is nothing to enforce at, and a startup
// that quietly dropped the request is indistinguishable from one that honored
// it. AfterApply refuses instead.
func TestStartCmd_AfterApply_ContainerEgressRequiresStepAttribution(t *testing.T) {
	cmd := &StartCmd{ContainerEgress: ContainerEgressEnforce}
	require.ErrorContains(t, cmd.AfterApply(), "requires --step-attribution")

	// Observe is not exempt: newContainerAttribution statically returns nil
	// without step attribution, so the posture would evaporate at runtime with
	// only a warning either way.
	cmd = &StartCmd{ContainerEgress: ContainerEgressObserve}
	require.ErrorContains(t, cmd.AfterApply(), "requires --step-attribution")

	cmd = &StartCmd{ContainerEgress: ContainerEgressEnforce, StepAttribution: true}
	require.NoError(t, cmd.AfterApply())

	// The GitHub preset implies step attribution; the GitLab preset implies
	// neither and must still refuse.
	cmd = &StartCmd{GithubAction: true, ContainerEgress: ContainerEgressEnforce}
	require.NoError(t, cmd.AfterApply())
	cmd = &StartCmd{GitlabCI: true, ContainerEgress: ContainerEgressEnforce}
	require.Error(t, cmd.AfterApply())
}

// The preset implies a posture but must never LOWER one the operator asked
// for: --github-action alone means observe, and an explicit enforce survives
// preset expansion (the CI job that proves phase 3b sets it through the
// CARGOWALL_CONTAINER_EGRESS env var, with the preset applied on top).
func TestStartCmd_AfterApply_GithubPresetDoesNotLowerEgressPosture(t *testing.T) {
	cmd := &StartCmd{GithubAction: true}
	require.NoError(t, cmd.AfterApply())
	require.Equal(t, ContainerEgressObserve, cmd.ContainerEgress)

	cmd = &StartCmd{GithubAction: true, ContainerEgress: ContainerEgressEnforce}
	require.NoError(t, cmd.AfterApply())
	require.Equal(t, ContainerEgressEnforce, cmd.ContainerEgress)
}

// The two ladders are enums, so every rung above off states its prerequisite
// once and the illegal rungs are unspellable rather than rejected by hand.
func TestStartCmd_AfterApply_TLSSNILadder(t *testing.T) {
	base := func(sni, egress string) *StartCmd {
		return &StartCmd{TLSSNI: sni, ContainerEgress: egress, StepAttribution: true}
	}

	// L7 rides the cgroup hook's program: it cannot adjudicate a packet that
	// hook never sees.
	require.ErrorContains(t, base(TLSSNIObserve, ContainerEgressOff).AfterApply(),
		"requires --container-egress")

	// Observe rides an observing hook happily — nothing drops at either layer.
	require.NoError(t, base(TLSSNIObserve, ContainerEgressObserve).AfterApply())

	// L7 only ever narrows a pass into a drop, so dropping on the L7 identity
	// means nothing while the hook it rides still passes what it would block.
	for _, sni := range []string{TLSSNIEnforce, TLSSNIEnforcePinned} {
		require.ErrorContains(t, base(sni, ContainerEgressObserve).AfterApply(),
			"requires --container-egress=enforce", "sni=%s", sni)
		require.NoError(t, base(sni, ContainerEgressEnforce).AfterApply(), "sni=%s", sni)
	}

	// A typo is a startup failure, not a silently-off feature.
	require.ErrorContains(t, base("enforced", ContainerEgressEnforce).AfterApply(),
		"--tls-sni must be one of")
	require.ErrorContains(t, base(TLSSNIObserve, "shadow").AfterApply(),
		"--container-egress must be one of")
}

func TestStartCmd_CIMode_GithubBeatsGitlabWhenBothSet(t *testing.T) {
	// Pathological config: both presets set. GitHub wins (arbitrary but
	// stable). Documented so callers can rely on it.
	cmd := &StartCmd{GithubAction: true, GitlabCI: true}
	assert.Equal(t, CIModeGithubAction, cmd.CIMode())
}

func TestStartCmd_AfterApply_BothPresetsSet_OnlyGithubHostsAllowed(t *testing.T) {
	// Both presets set: AfterApply must follow CIMode() precedence and
	// expand only the GitHub host-allow flag, not both. Otherwise the runtime
	// auto-allows would silently widen beyond what the documented mode promises.
	cmd := &StartCmd{GithubAction: true, GitlabCI: true}
	require.NoError(t, cmd.AfterApply())

	assert.True(t, cmd.AutoAllowGitHubHosts, "github-action wins, so GitHub hosts should be allowed")
	assert.False(t, cmd.AutoAllowGitlabHosts, "GitLab hosts must NOT be allowed when GitHub preset wins")
	assert.True(t, cmd.AutoAllowCloudMetadata, "shared plumbing should still be enabled")
}

// TestStartCmd_ApiFailureModeFlag exercises the kong wiring for the #96
// flags: the enum rejects unknown postures, and the defaults keep the flag
// inert when unset ("local" = pre-#96 behavior).
func TestStartCmd_ApiFailureModeFlag(t *testing.T) {
	parse := func(args ...string) (*CLI, error) {
		cli := &CLI{}
		parser, err := kong.New(cli, kong.Vars{"version": "test"})
		require.NoError(t, err)
		_, err = parser.Parse(args)
		return cli, err
	}

	cli, err := parse("start", "--dns-upstream", "8.8.8.8:53")
	require.NoError(t, err)
	assert.Equal(t, "local", cli.Start.ApiFailureMode, "default must stay local so the flag is inert when unset")
	assert.Equal(t, "/tmp/cargowall-failed", cli.Start.FailureFile)

	cli, err = parse("start", "--dns-upstream", "8.8.8.8:53", "--api-failure-mode", "audit")
	require.NoError(t, err)
	assert.Equal(t, "audit", cli.Start.ApiFailureMode)

	_, err = parse("start", "--dns-upstream", "8.8.8.8:53", "--api-failure-mode", "abort")
	require.Error(t, err, "kong enum must reject unknown failure modes")
}

// --dns-redirect was --dns-redirect-iptables until the redirect stopped
// using iptables; configs and workflows written against the old name, flag
// or env var, keep working.
func TestStartCmd_DNSRedirectOldNames(t *testing.T) {
	parse := func(args ...string) *CLI {
		cli := &CLI{}
		parser, err := kong.New(cli, kong.Vars{"version": "test"})
		require.NoError(t, err)
		_, err = parser.Parse(append([]string{"start", "--dns-upstream", "8.8.8.8:53"}, args...))
		require.NoError(t, err)
		return cli
	}
	assert.False(t, parse().Start.DNSRedirect)
	assert.True(t, parse("--dns-redirect").Start.DNSRedirect)
	assert.True(t, parse("--dns-redirect-iptables").Start.DNSRedirect)

	t.Setenv("CARGOWALL_DNS_REDIRECT_IPTABLES", "true")
	assert.True(t, parse().Start.DNSRedirect)
	t.Setenv("CARGOWALL_DNS_REDIRECT_IPTABLES", "")
	t.Setenv("CARGOWALL_DNS_REDIRECT", "true")
	assert.True(t, parse().Start.DNSRedirect)
}

// An env var that is SET BUT EMPTY (the `env: X: ${{ inputs.y }}` shape with
// an unset input) must fall back to the default, not refuse to start: a parse
// failure means no process, no sentinel, and a generic wait-ready timeout.
func TestStartCmd_ApiFailureMode_EmptyEnvFallsBackToDefault(t *testing.T) {
	t.Setenv("CARGOWALL_API_FAILURE_MODE", "")

	cli := &CLI{}
	parser, err := kong.New(cli, kong.Vars{"version": "test"})
	require.NoError(t, err)
	_, err = parser.Parse([]string{"start", "--dns-upstream", "8.8.8.8:53"})
	require.NoError(t, err, "an empty env value must not fail parsing")
	assert.Equal(t, ApiFailureModeLocal, cli.Start.ApiFailureMode)
}

// Invalid values are still rejected — just in AfterApply rather than by
// kong's enum, so the empty case above can be special-cased.
func TestStartCmd_ApiFailureMode_InvalidRejected(t *testing.T) {
	cmd := &StartCmd{ApiFailureMode: "abort"}
	err := cmd.AfterApply()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "api-failure-mode")
}

// The parser used to derive this flag's name from the field's, which splits
// "GitHub" in two, so only --auto-allow-git-hub-hosts was accepted while the
// README named --auto-allow-github-hosts. Both are accepted now.
func TestStartCmd_AutoAllowGitHubHostsNames(t *testing.T) {
	// The flag's default is asserted below, so neither its own variable nor
	// the preset that turns it on may reach the parser from the caller.
	t.Setenv("CARGOWALL_AUTO_ALLOW_GITHUB_HOSTS", "false")
	t.Setenv("CARGOWALL_GITHUB_ACTION", "false")
	parse := func(args ...string) *CLI {
		cli := &CLI{}
		parser, err := kong.New(cli, kong.Vars{"version": "test"})
		require.NoError(t, err)
		_, err = parser.Parse(append([]string{"start", "--dns-upstream", "8.8.8.8:53"}, args...))
		require.NoError(t, err)
		return cli
	}
	assert.False(t, parse().Start.AutoAllowGitHubHosts)
	assert.True(t, parse("--auto-allow-github-hosts").Start.AutoAllowGitHubHosts)
	assert.True(t, parse("--auto-allow-git-hub-hosts").Start.AutoAllowGitHubHosts)

	t.Setenv("CARGOWALL_AUTO_ALLOW_GITHUB_HOSTS", "true")
	assert.True(t, parse().Start.AutoAllowGitHubHosts)
}

// start and summary read the API token from the same variable, so a launcher
// can hand it to either without a flag.
func TestTokenFromEnvironment(t *testing.T) {
	t.Setenv("CODECARGO_AUTH_TOKEN", "from-env")
	parse := func(args ...string) *CLI {
		cli := &CLI{}
		parser, err := kong.New(cli, kong.Vars{"version": "test"})
		require.NoError(t, err)
		_, err = parser.Parse(args)
		require.NoError(t, err)
		return cli
	}
	assert.Equal(t, "from-env", parse("start", "--dns-upstream", "8.8.8.8:53").Start.Token)
	assert.Equal(t, "from-env", parse("summary", "--audit-log", "audit.json", "--steps", "[]").Summary.Token)
	assert.Equal(t, "from-flag",
		parse("start", "--dns-upstream", "8.8.8.8:53", "--token", "from-flag").Start.Token)
	assert.Equal(t, "from-flag",
		parse("summary", "--audit-log", "audit.json", "--steps", "[]", "--token", "from-flag").Summary.Token)
}

// Every row of the README's flag table names a flag `cargowall start`
// accepts, bound to the variable the row gives it, or to none where the row
// gives none. A name the parser derives is not always the name a reader
// would write. A row the test cannot read fails it, so no row goes unchecked.
func TestReadmeFlagTableMatchesParser(t *testing.T) {
	readme, err := os.ReadFile("../README.md")
	require.NoError(t, err)
	// The table is the rows under this header, up to the first line that is
	// not a row: another command's table elsewhere in the README is not this one.
	_, table, found := strings.Cut(string(readme), "| Flag | Env | Purpose |\n|---|---|---|\n")
	require.True(t, found, "the README's flag table was not found")
	parser, err := kong.New(&CLI{}, kong.Vars{"version": "test"})
	require.NoError(t, err)

	envs := map[string][]string{}
	for _, f := range parser.Model.Flags {
		envs["--"+f.Name] = f.Envs
	}
	for _, node := range parser.Model.Children {
		if node.Name != "start" {
			continue
		}
		for _, f := range node.Flags {
			envs["--"+f.Name] = f.Envs
		}
	}

	// A row is a flag, then one variable or a dash for none.
	rowPattern := regexp.MustCompile("^\\| `(--[a-z0-9-]+)` \\| (?:`([A-Z0-9_]+)`|—) \\|")
	rows := 0
	for _, line := range strings.Split(table, "\n") {
		if !strings.HasPrefix(line, "|") {
			break
		}
		rows++
		row := rowPattern.FindStringSubmatch(line)
		if !assert.NotNil(t, row, "a row of the README's flag table is not a flag and its variable: %.80s", line) {
			continue
		}
		flag, env := row[1], row[2]
		bound, ok := envs[flag]
		if !assert.True(t, ok, "the README names %s, which cargowall start doesn't accept", flag) {
			continue
		}
		if env == "" {
			assert.Empty(t, bound, "the README gives %s no variable", flag)
		} else {
			assert.Contains(t, bound, env, "the README gives %s the variable %s", flag, env)
		}
	}
	require.NotZero(t, rows, "the README's flag table has no rows")
}
