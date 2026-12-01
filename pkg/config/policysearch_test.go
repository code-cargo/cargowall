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

package config

import (
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	cargowallv1pb "github.com/code-cargo/cargowall/pb/cargowall/v1"
	datapb "github.com/code-cargo/cargowall/pb/cargowall/v1/data"
)

// infos returns the INFO lines among logs.
func infos(logs []string) []string {
	var out []string
	for _, line := range logs {
		if strings.Contains(line, "level=INFO") {
			out = append(out, line)
		}
	}
	return out
}

func enforcingPolicy(searchDomains ...string) *cargowallv1pb.CargoWallPolicy {
	return &cargowallv1pb.CargoWallPolicy{
		Mode:          datapb.CargoWallMode_CARGO_WALL_MODE_ENFORCE,
		DefaultAction: datapb.CargoWallActionType_CARGO_WALL_ACTION_TYPE_DENY,
		Rules: []*cargowallv1pb.CargoWallPolicy_Rule{{
			Type:   datapb.CargoWallRuleType_CARGO_WALL_RULE_TYPE_HOSTNAME,
			Value:  "github.com",
			Action: datapb.CargoWallActionType_CARGO_WALL_ACTION_TYPE_ALLOW,
		}},
		SearchDomains: searchDomains,
	}
}

// One search domain cargowall refuses, merged in from anywhere up the
// policy chain, must not refuse the policy: the run would fall to the
// policy-fetch failure posture and nothing in the policy would apply.
func TestLoadConfigFromCargoWall_InvalidSearchDomainDropped(t *testing.T) {
	logs := captureLogs(t)
	cm := NewConfigManager()
	require.NoError(t, cm.LoadConfigFromCargoWall(enforcingPolicy(".compute.internal", "corp", ".corp.example.com")))

	assert.False(t, cm.IsAuditMode(), "the policy loads and enforces")
	assert.Equal(t, []string{".compute.internal", ".corp.example.com"}, cm.GetSearchDomains())
	assert.True(t, cm.HasSearchDomainSuffix("build.corp.example.com"), "the valid entries apply")
	assert.Equal(t, ActionDeny, cm.GetDefaultAction())
	assert.Len(t, cm.config.Rules, 1, "the rules apply")

	ws := warns(*logs)
	require.Len(t, ws, 1)
	assert.Contains(t, ws[0], `\"corp\": a single label`, "the Warn names the entry and its reason")
	assert.Contains(t, ws[0], "the rest of the policy loaded")
}

func TestLoadConfigFromCargoWall_OnlySearchDomainInvalid(t *testing.T) {
	logs := captureLogs(t)
	cm := NewConfigManager()
	require.NoError(t, cm.LoadConfigFromCargoWall(enforcingPolicy("co.uk")))

	assert.False(t, cm.IsAuditMode())
	assert.Empty(t, cm.GetSearchDomains())
	assert.Len(t, cm.config.Rules, 1)
	assert.Len(t, warns(*logs), 1)
}

// Several refused entries share one Warn line: each Warn becomes a job
// annotation, and an always-active Kubernetes suffix is no misconfiguration
// at all, so it is reported at Info.
func TestLoadConfigFromCargoWall_SearchDomainDropClasses(t *testing.T) {
	refused := []struct{ domain, reason string }{
		{"corp", "a single label"},
		{"github.io", "a public suffix"},
		{"co.uk", "a public suffix"},
		{"", "empty"},
		{"bad_label.example.com", "a character outside a-z, 0-9 and hyphen"},
		{"corp..example.com", "an empty label"},
		{"-corp.example.com", "a label that starts or ends with a hyphen"},
		{strings.Repeat("a", 64) + ".example.com", "a label longer than 63 octets"},
		{"10.in-addr.arpa", "under a reverse-lookup zone"},
	}

	for _, tc := range refused {
		t.Run(tc.domain, func(t *testing.T) {
			logs := captureLogs(t)
			cm := NewConfigManager()
			require.NoError(t, cm.LoadConfigFromCargoWall(enforcingPolicy(tc.domain, ".compute.internal")))
			assert.Equal(t, []string{".compute.internal"}, cm.GetSearchDomains())
			ws := warns(*logs)
			require.Len(t, ws, 1)
			assert.Contains(t, ws[0], tc.reason)
		})
	}

	t.Run("svc.cluster.local", func(t *testing.T) {
		logs := captureLogs(t)
		cm := NewConfigManager()
		require.NoError(t, cm.LoadConfigFromCargoWall(enforcingPolicy("svc.cluster.local", ".compute.internal")))
		assert.Equal(t, []string{".compute.internal"}, cm.GetSearchDomains())
		assert.Empty(t, warns(*logs), "an always-active suffix changes nothing, so it is not a Warn")
		var dropped []string
		for _, line := range infos(*logs) {
			if strings.Contains(line, "always active for stripping") {
				dropped = append(dropped, line)
			}
		}
		require.Len(t, dropped, 1)
		assert.Contains(t, dropped[0], `domains="\"svc.cluster.local\""`, "as the operator wrote it")
	})

	t.Run("all together", func(t *testing.T) {
		logs := captureLogs(t)
		cm := NewConfigManager()
		require.NoError(t, cm.LoadConfigFromCargoWall(enforcingPolicy(
			"corp", "github.io", "co.uk", "svc.cluster.local", ".compute.internal")))
		assert.Equal(t, []string{".compute.internal"}, cm.GetSearchDomains())
		ws := warns(*logs)
		require.Len(t, ws, 1, "one Warn covers every refused entry")
		for _, d := range []string{`\"corp\": a single label`, `\"github.io\": a public suffix`, `\"co.uk\": a public suffix`} {
			assert.Contains(t, ws[0], d)
		}
		assert.Contains(t, ws[0], "count=3")
		assert.NotContains(t, ws[0], "svc.cluster.local")
	})
}

// The operator of one run writes the local file and the environment, so a
// bad entry there still stops the load, on the first invalid entry.
func TestLocalAndEnvSearchDomainsStillFailOnInvalid(t *testing.T) {
	for _, d := range []string{"corp", "github.io", "co.uk", "svc.cluster.local"} {
		t.Run(d, func(t *testing.T) {
			cm := NewConfigManager()
			err := cm.LoadConfig(writeJSONConfig(t,
				`{"defaultAction": "deny", "searchDomains": [".compute.internal", "`+d+`"]}`))
			require.Error(t, err, "local file")
			assert.Contains(t, err.Error(), "."+d)

			clearOtherCargowallEnv(t)
			t.Setenv("CARGOWALL_SEARCH_DOMAINS", ".compute.internal,"+d)
			err = NewConfigManager().LoadFromEnv()
			require.Error(t, err, "environment")
			assert.Contains(t, err.Error(), "CARGOWALL_SEARCH_DOMAINS")
			assert.Contains(t, err.Error(), `".`+d+`"`, "the error names the offending entry")
		})
	}
}

// home.arpa is on the PSL, but nobody can register a name under it (RFC
// 8375), and a home network's hosts are named directly under it: every
// loader accepts it as a search domain, and a name under it too.
func TestHomeArpaSearchDomainAccepted(t *testing.T) {
	for _, d := range []string{"home.arpa", ".Home.Arpa.", "lab.home.arpa"} {
		want := normalizeSearchDomain(d)
		t.Run(d, func(t *testing.T) {
			class, err := classifySearchDomain(want)
			require.NoError(t, err)
			assert.Equal(t, searchDomainOK, class)

			cm := NewConfigManager()
			require.NoError(t, cm.LoadConfig(writeJSONConfig(t,
				`{"defaultAction": "deny", "searchDomains": [".compute.internal", "`+d+`"]}`)), "local file")
			assert.Contains(t, cm.GetSearchDomains(), want, "local file")

			clearOtherCargowallEnv(t)
			t.Setenv("CARGOWALL_SEARCH_DOMAINS", ".compute.internal,"+d)
			cm = NewConfigManager()
			require.NoError(t, cm.LoadFromEnv(), "environment")
			assert.Contains(t, cm.GetSearchDomains(), want, "environment")

			logs := captureLogs(t)
			cm = NewConfigManager()
			require.NoError(t, cm.LoadConfigFromCargoWall(enforcingPolicy(d, ".compute.internal")))
			assert.ElementsMatch(t, []string{want, ".compute.internal"}, cm.GetSearchDomains(), "CodeCargo policy")
			assert.Empty(t, warns(*logs), "nothing dropped")
		})
	}
}

// Reverse-zone entries are dropped with the others, on the one Warn line,
// not each on a line of its own.
func TestLoadConfigFromCargoWall_ReverseZoneAndRefusedShareOneWarn(t *testing.T) {
	logs := captureLogs(t)
	cm := NewConfigManager()
	require.NoError(t, cm.LoadConfigFromCargoWall(enforcingPolicy(
		"10.in-addr.arpa", "168.192.in-addr.arpa", "ip6.arpa", "corp", ".compute.internal")))
	assert.Equal(t, []string{".compute.internal"}, cm.GetSearchDomains())
	ws := warns(*logs)
	require.Len(t, ws, 1, "one Warn for every drop: %v", ws)
	assert.Contains(t, ws[0], "count=4")
	for _, d := range []string{`\"10.in-addr.arpa\": under`, `\"168.192.in-addr.arpa\": under`, `\"ip6.arpa\": under`, `\"corp\": a single label`} {
		assert.Contains(t, ws[0], d)
	}
}

// The line names at most maxReportedSearchDomains entries and counts the
// rest, so a long merged list still makes a readable annotation.
func TestLoadConfigFromCargoWall_SearchDomainWarnIsCapped(t *testing.T) {
	logs := captureLogs(t)
	var domains []string
	for i := 0; i < maxReportedSearchDomains+5; i++ {
		domains = append(domains, fmt.Sprintf("corp%d", i))
	}
	require.NoError(t, NewConfigManager().LoadConfigFromCargoWall(enforcingPolicy(domains...)))
	ws := warns(*logs)
	require.Len(t, ws, 1)
	assert.Contains(t, ws[0], fmt.Sprintf("count=%d", maxReportedSearchDomains+5))
	assert.Contains(t, ws[0], "and 5 more")
	assert.Contains(t, ws[0], `\"corp9\": a single label; and 5 more`)
	assert.NotContains(t, ws[0], `\"corp10\"`)
}

// A policy that fails to load after its search domains were filtered, in
// applyLoadedConfig, says nothing about them: the line would claim the rest
// of the policy loaded.
func TestLoadConfigFromCargoWall_NoSearchDomainReportWhenLoadFails(t *testing.T) {
	logs := captureLogs(t)
	policy := enforcingPolicy("corp", "svc.cluster.local")
	// ICMP has no ports: applyLoadedConfig refuses a port on it.
	policy.Rules = append(policy.Rules, &cargowallv1pb.CargoWallPolicy_Rule{
		Type:   datapb.CargoWallRuleType_CARGO_WALL_RULE_TYPE_CIDR,
		Value:  "168.63.129.16/32",
		Action: datapb.CargoWallActionType_CARGO_WALL_ACTION_TYPE_ALLOW,
		Ports:  []*cargowallv1pb.CargoWallPolicy_PortRule{{Port: 8, Protocol: datapb.CargoWallProtocol_CARGO_WALL_PROTOCOL_ICMP}},
	})
	require.Error(t, NewConfigManager().LoadConfigFromCargoWall(policy))
	for _, line := range *logs {
		assert.NotContains(t, line, "Search domains in the CodeCargo policy")
	}
}

// A suffix written as an FQDN, with its trailing dot, is the same suffix.
func TestLoadConfigFromCargoWall_SearchDomainTrailingDot(t *testing.T) {
	logs := captureLogs(t)
	cm := NewConfigManager()
	require.NoError(t, cm.LoadConfigFromCargoWall(enforcingPolicy("corp.example.com.", ".compute.internal.")))
	assert.Equal(t, []string{".corp.example.com", ".compute.internal"}, cm.GetSearchDomains())
	assert.Empty(t, warns(*logs))
}

// The Warn names each entry as the operator wrote it, every one of them:
// the same suffix spelled differently at two levels is two places to fix.
func TestLoadConfigFromCargoWall_SearchDomainReportsWhatWasWritten(t *testing.T) {
	logs := captureLogs(t)
	require.NoError(t, NewConfigManager().LoadConfigFromCargoWall(enforcingPolicy("Corp", " corp ")))
	ws := warns(*logs)
	require.Len(t, ws, 1)
	assert.Contains(t, ws[0], "count=2")
	assert.Contains(t, ws[0], `\"Corp\": a single label; \" corp \": a single label`)
}

// Each named entry is cut to maxReportedSearchDomainLen bytes, so an
// oversized entry can't make the annotation huge.
func TestLoadConfigFromCargoWall_SearchDomainEntryTruncated(t *testing.T) {
	logs := captureLogs(t)
	long := strings.Repeat("x", 5000) + ".example.com"
	require.NoError(t, NewConfigManager().LoadConfigFromCargoWall(enforcingPolicy(long)))
	ws := warns(*logs)
	require.Len(t, ws, 1)
	assert.Contains(t, ws[0], strings.Repeat("x", maxReportedSearchDomainLen)+`\"…`)
	assert.Less(t, len(ws[0]), 1000)
}

// A blank entry is cut like any other, and a cut never splits a rune.
func TestReportedSearchDomain(t *testing.T) {
	assert.Equal(t, `"corp"`, reportedSearchDomain("corp"))
	assert.Equal(t, `""`, reportedSearchDomain(""))
	blank := reportedSearchDomain(strings.Repeat(" ", 5000))
	assert.Equal(t, strconv.Quote(strings.Repeat(" ", maxReportedSearchDomainLen))+"…", blank)
	tabs := reportedSearchDomain(strings.Repeat("\t", 5000))
	assert.LessOrEqual(t, len(tabs), 4*maxReportedSearchDomainLen+5)
	binary := reportedSearchDomain(strings.Repeat("\xff", 5000))
	assert.LessOrEqual(t, len(binary), 4*maxReportedSearchDomainLen+5, "the stated bound holds for the worst escape")
	// "é" is two bytes; one straddles the cut.
	wide := strings.Repeat("a", maxReportedSearchDomainLen-1) + "é" + "b.example"
	got := reportedSearchDomain(wide)
	assert.True(t, utf8.ValidString(got), "the cut must not split a rune: %q", got)
	assert.Equal(t, strconv.Quote(strings.Repeat("a", maxReportedSearchDomainLen-1))+"…", got)
}

// The local file and the environment drop an entry under a reverse-lookup
// zone rather than fail on it, though validateSearchDomain refuses one: they
// drop it in normalization, before they validate. AddSearchDomains skips it
// with its usual warning.
func TestReverseZoneSearchDomainDroppedByLocalLoaders(t *testing.T) {
	cm := NewConfigManager()
	require.NoError(t, cm.LoadConfig(writeJSONConfig(t,
		`{"defaultAction": "deny", "searchDomains": [".10.in-addr.arpa", ".compute.internal"]}`)), "local file")
	assert.Equal(t, []string{".compute.internal"}, cm.GetSearchDomains())

	clearOtherCargowallEnv(t)
	t.Setenv("CARGOWALL_SEARCH_DOMAINS", ".10.in-addr.arpa,.compute.internal")
	cm = NewConfigManager()
	require.NoError(t, cm.LoadFromEnv(), "environment")
	assert.Equal(t, []string{".compute.internal"}, cm.GetSearchDomains())

	require.Error(t, validateSearchDomains([]string{".10.in-addr.arpa"}),
		"validating a reverse-zone entry directly fails: the loaders must drop it first")

	logs := captureLogs(t)
	cm = NewConfigManager()
	cm.AddSearchDomains([]string{".10.in-addr.arpa", ".internal.cloudapp.net"}, slog.Default())
	assert.Equal(t, []string{".internal.cloudapp.net"}, cm.GetSearchDomains())
	ws := warns(*logs)
	require.Len(t, ws, 1)
	assert.Contains(t, ws[0], "Skipping invalid auto-added search domain")
	assert.Contains(t, ws[0], "under a reverse-lookup zone")
}

// An entry repeated down the merge chain is named once, so repeats don't
// use up the cap.
func TestLoadConfigFromCargoWall_SearchDomainRepeatsCollapsed(t *testing.T) {
	logs := captureLogs(t)
	domains := []string{"corp", "corp", "corp", "co.uk", "co.uk"}
	for i := 0; i < maxReportedSearchDomains; i++ {
		domains = append(domains, "corp")
	}
	require.NoError(t, NewConfigManager().LoadConfigFromCargoWall(enforcingPolicy(domains...)))
	ws := warns(*logs)
	require.Len(t, ws, 1)
	assert.Contains(t, ws[0], "count=2")
	assert.Equal(t, 1, strings.Count(ws[0], `\"corp\": a single label`))
	assert.Contains(t, ws[0], `\"co.uk\": a public suffix`)
	assert.NotContains(t, ws[0], "more")
}
