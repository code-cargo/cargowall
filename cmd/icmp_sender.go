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
	"log/slog"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/code-cargo/cargowall/bpf"
	cargowallEbpf "github.com/code-cargo/cargowall/pkg/ebpf"
	"github.com/code-cargo/cargowall/pkg/events"
	"github.com/code-cargo/cargowall/pkg/podenv"
)

// loadSockObjects loads the ICMP-sender hook (bpf/sockbpf.c) onto the tcbpf
// collection's socket-owner maps; a seam for the fallback's test. Its
// rejection is logged at Debug: attachICMPSenders reports it.
var loadSockObjects = func(tc *bpf.TcBpfObjects, logger *slog.Logger, objs *bpf.SockBpfObjects) error {
	spec, err := bpf.LoadSockBpf()
	if err != nil {
		return err
	}
	shared, err := bpf.SockMapsFrom(spec, tc)
	if err != nil {
		return err
	}
	return cargowallEbpf.LoadObjectsAttempt(logger, "sockbpf", spec, ebpf.CollectionOptions{
		MapReplacements: shared,
		Programs:        ebpf.ProgramOptions{LogLevel: ebpf.LogLevelBranch | ebpf.LogLevelStats},
	}, objs, true)
}

// attachICMPSenders records the owner of each ping and raw socket created
// from here on, beside the connect and sendmsg hooks, so a denied ICMP
// packet's event names its process. It is optional: where the kernel won't
// load or attach the hook, startup goes on exactly as without it, with one
// Info line, and the TC program and the other hooks are untouched (it is a
// collection of its own). Only where the hook sees every socket that can
// send through this TC hook (shape.RootSeesEverySocket) can a process's raw
// ICMP socket be told from the kernel's own, so only there is the kernel's
// answer to inbound traffic dropped without a denial
// (events.SetICMPOwnersComplete); elsewhere owners are still recorded, and
// every denied ICMP packet is reported, as before. A socket opened before it
// attached stays unrecorded. The returned func detaches it and logs how many
// such answers were dropped.
func attachICMPSenders(tc *bpf.TcBpfObjects, shape podenv.Shape, logger *slog.Logger) (detach func()) {
	const off = "ICMP senders will not be named: ping and raw socket owners are not recorded, " +
		"so every denied ICMP packet is reported as a block, the kernel's answers to inbound traffic included"
	var objs bpf.SockBpfObjects
	if err := loadSockObjects(tc, logger, &objs); err != nil {
		logger.Info(off, "reason", cargowallEbpf.RejectionReason(err))
		return func() {}
	}
	l, err := link.AttachCgroup(link.CgroupOptions{
		Path:    podenv.CgroupRoot,
		Attach:  ebpf.AttachCGroupInetSockCreate,
		Program: objs.CwCgSockIcmp,
	})
	if err != nil {
		_ = objs.Close()
		logger.Info(off, "reason", err)
		return func() {}
	}
	if why := shape.RootSeesEverySocket(); why != nil {
		logger.Info("ICMP senders are named, but every denied ICMP packet is reported as a block, the kernel's "+
			"answers to inbound traffic included: the hook may not see every socket that sends through this interface",
			"reason", why)
	} else {
		events.SetICMPOwnersComplete(true)
	}
	return func() {
		events.SetICMPOwnersComplete(false)
		_ = l.Close()
		_ = objs.Close()
		if n := events.InboundICMPAnswersDropped(); n > 0 {
			logger.Info("ICMP replies to inbound traffic dropped, not reported as denials", "total", n)
		}
	}
}
