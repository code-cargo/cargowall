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

	"github.com/cilium/ebpf"
)

// SizeReplacements sizes each map of spec that replacements replaces as the
// loaded map that replaces it, for the load's MapReplacements, which refuse
// a map whose spec doesn't match. A collection sharing tcbpf's maps needs
// it: tcbpf sizes them at its load (cmd's loadTcSpec shrinks the step maps
// when step attribution is off, and SizeRuleMaps sizes the rule maps for
// the policy), so a stand-in's declared size can be wrong.
func SizeReplacements(spec *ebpf.CollectionSpec, replacements map[string]*ebpf.Map) error {
	for name, m := range replacements {
		ms := spec.Maps[name]
		if ms == nil || m == nil {
			return errors.New("map " + name + " is shared, and the spec or the loaded collection lacks it (stale generated code)")
		}
		ms.MaxEntries = m.MaxEntries()
	}
	return nil
}

// SockMapsFrom is a sockbpf spec's MapReplacements: tcbpf's socket-owner
// maps, the spec's stand-ins sized as they were loaded (SizeReplacements).
func SockMapsFrom(spec *ebpf.CollectionSpec, tc *TcBpfObjects) (map[string]*ebpf.Map, error) {
	shared := map[string]*ebpf.Map{
		SockBpfMapMapSockPid:   tc.MapSockPid,
		SockBpfMapMapTaskNspid: tc.MapTaskNspid,
	}
	if err := SizeReplacements(spec, shared); err != nil {
		return nil, err
	}
	return shared, nil
}
