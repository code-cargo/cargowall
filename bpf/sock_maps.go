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

// SockMapsFrom sizes a sockbpf spec's maps as the loaded tcbpf collection's
// that it shares, and returns them as the load's MapReplacements: tcbpf's
// map_task_nspid is shrunk when step attribution is off (cmd's loadTcSpec),
// and a replacement must match its spec.
func SockMapsFrom(spec *ebpf.CollectionSpec, tc *TcBpfObjects) (map[string]*ebpf.Map, error) {
	shared := map[string]*ebpf.Map{
		SockBpfMapMapSockPid:   tc.MapSockPid,
		SockBpfMapMapTaskNspid: tc.MapTaskNspid,
	}
	for name, m := range shared {
		ms := spec.Maps[name]
		if ms == nil || m == nil {
			return nil, errors.New("sockbpf shares " + name + " with tcbpf, and one of them lacks it (stale generated code)")
		}
		ms.MaxEntries = m.MaxEntries()
	}
	return shared, nil
}
