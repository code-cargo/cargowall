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

package podenv

import (
	"strings"
	"testing"
)

// A hook at the machine's root sees every socket; a private cgroup
// namespace's root, or a tree that is not ours, may not.
func TestRootSeesEverySocket(t *testing.T) {
	for _, tc := range []struct {
		name  string
		shape Shape
		want  string // "" for nil, else part of the error
	}{
		{"runner VM", Shape{CgroupNS: CgroupNSHost, PidNS: PidNSHost, CgroupPath: "/", CgroupMount: CgroupMountOurs}, ""},
		{"privileged pod, host cgroup namespace", Shape{CgroupNS: CgroupNSHost, PidNS: PidNSPrivate, CgroupPath: "/kubepods/pod1/c1", CgroupMount: CgroupMountOurs}, ""},
		{"private cgroup namespace", Shape{CgroupNS: CgroupNSPrivate, CgroupPath: "/", CgroupMount: CgroupMountOurs}, "private cgroup namespace"},
		{"a tree that is not ours", Shape{CgroupNS: CgroupNSHost, CgroupPath: "/", CgroupMount: CgroupMountOther, CgroupMountReason: "a bind mount"}, "not the cgroup tree"},
		{"mount unknown", Shape{CgroupNS: CgroupNSHost, CgroupPath: "/", CgroupMount: CgroupMountUnknown, CgroupMountReason: "no mountinfo"}, "cannot show"},
		{"cgroup namespace unknown", Shape{CgroupNS: CgroupNSUnknown, CgroupNSReason: "no /proc"}, "unknown"},
	} {
		err := tc.shape.RootSeesEverySocket()
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: RootSeesEverySocket() = %v, want nil", tc.name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: RootSeesEverySocket() = %v, want an error containing %q", tc.name, err, tc.want)
		}
	}
}
