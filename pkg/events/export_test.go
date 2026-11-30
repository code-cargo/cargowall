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

package events

import (
	"log/slog"

	"github.com/code-cargo/cargowall/pkg/config"
)

// ProcessEventForTest runs one event through processEvent, as the ring-buffer
// reader does, for tests outside the package (the summary's end-to-end).
func ProcessEventForTest(ev BpfBlockedEvent, cm *config.Manager, audit *AuditLogger, logger *slog.Logger) {
	reverseDNS.reset()
	processEvent(makeBpfEvent(ev), cm, nil, audit, nil, nil, logger, nil)
}
