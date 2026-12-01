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

package bpf

import (
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	cargowallEbpf "github.com/code-cargo/cargowall/pkg/ebpf"
)

// verifierBudgetPct is the share of the verifier's instruction limit any one
// program may use on the kernel running this suite. It is deliberately well
// under 100%: the count is kernel-specific and the two kernels we measure do
// not even agree on the direction (the inlined cw_cg_egress was 657k on
// the 6.17 kernel CI runs on and over the limit on Blacksmith's 6.6; as a
// global function it is 114k on 6.17 and 52k on 6.6), so creep that is still
// comfortable here can be what another verifier turns into a load failure.
// Raising this needs a measurement on the kernels customers boot, not just a
// green CI on the CI kernel: the verifier-budget workflow runs this test on
// 5.15, 6.6 and the newest LTS.
const verifierBudgetPct = 80.0

// verifierGateEnv marks a run as the verifier-budget gate (the verifier-budget
// workflow and `make verifier-budget`). The suite skips what the current
// environment cannot load; the gate's job is to measure every program, so
// there an unmeasured program is a failure, not a skip.
const verifierGateEnv = "CARGOWALL_VERIFIER_GATE"

// skipUnmeasured skips t, or fails it when the run is the verifier-budget
// gate. Every path on which TestVerifierBudget leaves a program unmeasured
// comes through here; the rest of the suite skips through requireBPF and
// never reads the gate.
func skipUnmeasured(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv(verifierGateEnv) != "" {
		t.Fatalf(format+" (unmeasured; %s is set)", append(args, verifierGateEnv)...)
	}
	t.Skipf(format, args...)
}

// TestVerifierBudget loads every program of every collection with verifier
// statistics and logs the processed-instruction count per program, so the
// number is in the test output on whatever kernel runs the suite (grep
// "verifier:"). One subtest per program, each loaded on its own from a copy
// of the spec with the other programs removed: a whole-collection load stops
// at the first rejection, which would hide the numbers of the programs
// behind it. A verifier rejection or a missing stats line fails that
// subtest; a program this environment cannot load at all (no kernel BTF for
// the step collection, say) skips it, so the run shows the program was not
// measured rather than passing — and fails it under the gate, see
// skipUnmeasured.
func TestVerifierBudget(t *testing.T) {
	if !bpfAvailable {
		skipUnmeasured(t, "BPF not available (requires root/CAP_BPF)")
	}

	// The counts below mean nothing without the kernel that produced them.
	var uts unix.Utsname
	require.NoError(t, unix.Uname(&uts))
	t.Logf("verifier: kernel=%s", unix.ByteSliceToString(uts.Release[:]))

	collections := []struct {
		name    string
		load    func() (*ebpf.CollectionSpec, error)
		prepare func(*ebpf.CollectionSpec) error
	}{
		{"tcbpf", LoadTcBpf, nil},
		// Optional, loaded beside tcbpf on its maps; a rejection there costs
		// only the ICMP sender's name, but it is measured like the rest.
		{"sockbpf", LoadSockBpf, nil},
		// pidns_ino gates the namespace walk; at its zero default the
		// verifier prunes that code as dead and cw_step_fork would be
		// under-counted. Set it the way steps.Start does.
		{"stepbpf", LoadStepBpf, func(spec *ebpf.CollectionSpec) error {
			return spec.Variables[StepBpfVarPidnsIno].Set(pidnsInode(t))
		}},
		// Loaded only in a privileged pod, with pidns_ino set as for stepbpf
		// and a subtree, as there: at zero the subtree check is pruned.
		{"scopebpf", LoadScopeBpf, func(spec *ebpf.CollectionSpec) error {
			if err := spec.Variables[ScopeBpfVarSubtreeCgroup].Set(uint64(1)); err != nil {
				return err
			}
			return spec.Variables[ScopeBpfVarPidnsIno].Set(pidnsInode(t))
		}},
		{"originbpf", LoadOriginBpf, nil},
		// The scope is a load-time constant, so a privileged pod runs a
		// different program from a runner VM's. Measure both.
		{"originbpf_scoped", LoadOriginBpf, scopeOrigin},
		// The step-rules gate is a load-time constant too: a job whose
		// steps have rules of their own runs the verdict with the step
		// tier in it, which at zero the verifier prunes.
		{"tcbpf_steprules", LoadTcBpf, stepRulesOn},
		{"originbpf_steprules", LoadOriginBpf, stepRulesOn},
		{"originbpf_scoped_steprules", LoadOriginBpf, func(spec *ebpf.CollectionSpec) error {
			if err := scopeOrigin(spec); err != nil {
				return err
			}
			return stepRulesOn(spec)
		}},
	}

	for _, c := range collections {
		spec, err := c.load()
		require.NoError(t, err, "load %s spec", c.name)
		if c.prepare != nil {
			require.NoError(t, c.prepare(spec), "prepare %s spec", c.name)
		}
		names := make([]string, 0, len(spec.Programs))
		for n := range spec.Programs {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			t.Run(c.name+"/"+name, func(t *testing.T) {
				one := spec.Copy()
				for n := range one.Programs {
					if n != name {
						delete(one.Programs, n)
					}
				}
				coll, err := ebpf.NewCollectionWithOptions(one, ebpf.CollectionOptions{
					Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats},
				})
				if err != nil {
					var verr *ebpf.VerifierError
					if !errors.As(err, &verr) {
						skipUnmeasured(t, "verifier: collection=%s program=%s not loadable here: %v", c.name, name, err)
					}
					// The rejection is the finding: report it in the same
					// shape as a passing line, with the count when the log
					// has one.
					processed := "unknown"
					pct := "unknown"
					if insns, ok := cargowallEbpf.ParseVerifierInsns(strings.Join(verr.Log, "\n")); ok {
						processed = itoa(insns)
						pct = ftoa(100 * float64(insns) / cargowallEbpf.InsnLimit)
					}
					t.Errorf("verifier: collection=%s program=%s processed=%s pct=%s FAILED: %v",
						c.name, name, processed, pct, verr.Cause)
					return
				}
				defer coll.Close()
				insns, ok := cargowallEbpf.VerifierInsns(coll.Programs[name])
				if !ok {
					t.Errorf("verifier: collection=%s program=%s loaded but its verifier log has no stats line", c.name, name)
					return
				}
				pct := 100 * float64(insns) / cargowallEbpf.InsnLimit
				t.Logf("verifier: collection=%s program=%s processed=%d pct=%.1f", c.name, name, insns, pct)
				if pct > verifierBudgetPct {
					t.Errorf("%s/%s uses %.1f%% of the verifier budget (tripwire %.0f%%)", c.name, name, pct, verifierBudgetPct)
				}
			})
		}
	}
}

// scopeOrigin sets the origin collection's scope as a privileged pod's is,
// with the job's subtree set: at zero the verifier prunes the scope check.
func scopeOrigin(spec *ebpf.CollectionSpec) error {
	if err := spec.Variables[OriginBpfVarScopeSubtreeCgroup].Set(uint64(1)); err != nil {
		return err
	}
	return spec.Variables[OriginBpfVarScopeSubtreeLevel].Set(uint32(3))
}

// stepRulesOn turns on the step-rules gate of a collection including
// verdict.h.
func stepRulesOn(spec *ebpf.CollectionSpec) error { return SetStepRules(spec, true) }

func itoa(n int) string { return strconv.Itoa(n) }

func ftoa(f float64) string { return strconv.FormatFloat(f, 'f', 1, 64) }
