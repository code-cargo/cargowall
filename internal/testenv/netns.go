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

package testenv

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// VethPair makes two named network namespaces joined by a veth pair, named
// for prefix and this process: vA at 10.98.0.1/24 and 2001:db8:98::1/64 in
// the first, vB at 10.98.0.2/24 and 2001:db8:98::2/64 in the second, both
// up with loopback, the IPv6 addresses usable at once (no duplicate address
// detection). Both go at cleanup.
// It skips where there is no ip or no veth (SkipUnlessStrict).
func VethPair(t *testing.T, prefix string) (a, b string) {
	t.Helper()
	if _, err := exec.LookPath("ip"); err != nil {
		SkipUnlessStrict(t, "needs iproute2's ip")
	}
	// One a run that died left behind, its process gone, is no one's.
	for _, side := range []string{"a", "b"} {
		stale, _ := filepath.Glob("/run/netns/" + prefix + side + "-*")
		for _, path := range stale {
			pid := strings.TrimPrefix(filepath.Base(path), prefix+side+"-")
			if _, err := os.Stat("/proc/" + pid); errors.Is(err, os.ErrNotExist) {
				_ = exec.Command("ip", "netns", "del", filepath.Base(path)).Run()
			}
		}
	}
	a, b = fmt.Sprintf("%sa-%d", prefix, os.Getpid()), fmt.Sprintf("%sb-%d", prefix, os.Getpid())
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	for _, ns := range []string{a, b} {
		ip("netns", "add", ns)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	}
	if out, err := exec.Command("ip", "-n", a, "link", "add", "vA", "type", "veth", "peer", "name", "vB", "netns", b).CombinedOutput(); err != nil {
		SkipUnlessStrict(t, "no veth support: %v: %s", err, out)
	}
	ip("-n", a, "addr", "add", "10.98.0.1/24", "dev", "vA")
	ip("-n", b, "addr", "add", "10.98.0.2/24", "dev", "vB")
	ip("-n", a, "-6", "addr", "add", "2001:db8:98::1/64", "dev", "vA", "nodad")
	ip("-n", b, "-6", "addr", "add", "2001:db8:98::2/64", "dev", "vB", "nodad")
	for _, ns := range []string{a, b} {
		ip("-n", ns, "link", "set", "lo", "up")
	}
	ip("-n", a, "link", "set", "vA", "up")
	ip("-n", b, "link", "set", "vB", "up")
	return a, b
}

// EnterNetns moves the calling goroutine into the named network namespace,
// on a thread locked to it for good: the thread exits with the goroutine
// rather than carry the namespace back into the scheduler's pool. Subtests
// run on other goroutines, outside it.
func EnterNetns(t *testing.T, name string) {
	t.Helper()
	f, err := os.Open("/run/netns/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	runtime.LockOSThread()
	if err := unix.Setns(int(f.Fd()), unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
}

// UDPSocketIn opens a UDP socket bound to bind:port in the named network
// namespace, IPv4 or IPv6 as bind is, on a thread that enters it and then
// dies with it, and closes it at cleanup.
func UDPSocketIn(t *testing.T, name, bind string, port int) int {
	t.Helper()
	type result struct {
		fd  int
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread exits in the namespace's stead
		f, err := os.Open("/run/netns/" + name)
		if err != nil {
			ch <- result{-1, err}
			return
		}
		defer f.Close()
		if err := unix.Setns(int(f.Fd()), unix.CLONE_NEWNET); err != nil {
			ch <- result{-1, err}
			return
		}
		addr := netip.MustParseAddr(bind)
		family := unix.AF_INET6
		var sa unix.Sockaddr = &unix.SockaddrInet6{Port: port, Addr: addr.As16()}
		if addr.Is4() {
			family = unix.AF_INET
			sa = &unix.SockaddrInet4{Port: port, Addr: addr.As4()}
		}
		fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			ch <- result{-1, err}
			return
		}
		if err := unix.Bind(fd, sa); err != nil {
			unix.Close(fd) // or it pins the namespace for the rest of the run
			ch <- result{-1, err}
			return
		}
		ch <- result{fd, nil}
	}()
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { unix.Close(r.fd) })
	return r.fd
}

// TCPListenerIn listens on address (host:port) in the named network
// namespace, made on a thread that enters it and then dies with it, and
// echoes back what each connection sends until it closes. Closed at cleanup.
func TCPListenerIn(t *testing.T, name, address string) net.Listener {
	t.Helper()
	type result struct {
		l   net.Listener
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread exits in the namespace's stead
		f, err := os.Open("/run/netns/" + name)
		if err != nil {
			ch <- result{nil, err}
			return
		}
		defer f.Close()
		if err := unix.Setns(int(f.Fd()), unix.CLONE_NEWNET); err != nil {
			ch <- result{nil, err}
			return
		}
		l, err := net.Listen("tcp", address)
		ch <- result{l, err}
	}()
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { r.l.Close() })
	go func() {
		for {
			c, err := r.l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return r.l
}
