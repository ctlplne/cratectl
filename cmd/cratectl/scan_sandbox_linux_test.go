// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// sandboxedTestCommand runs a program as the agent would under its sandbox,
// with this test binary as the launcher.
func sandboxedTestCommand(t *testing.T, inputs []string, work, program string, args ...string) (string, error) {
	t.Helper()
	abi := landlockABI()
	if abi < 1 {
		t.Fatal("this kernel offers no Landlock; the scan sandbox is required on Linux")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	agentSandbox = &sandboxPolicy{self: self, abi: abi}
	defer func() { agentSandbox = nil }()
	var out bytes.Buffer
	cmd := scannerCommand(context.Background(), program, inputs, work, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	return out.String(), err
}

// An analyzer under the sandbox reads its inputs and writes its private
// directory, but cannot read or write anything else, such as the agent's
// credentials, and from Landlock ABI 4 cannot connect over TCP.
func TestScannerSandboxConfinesFilesAndNetwork(t *testing.T) {
	staging, secrets := t.TempDir(), t.TempDir()
	work := filepath.Join(staging, "work")
	if err := os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	if os.WriteFile(filepath.Join(staging, "input.txt"), []byte("visible input\n"), 0600) != nil ||
		os.WriteFile(filepath.Join(secrets, "token"), []byte("agent credential\n"), 0600) != nil {
		t.Fatal("fixtures")
	}
	script := "cat " + staging + "/input.txt; cat " + secrets + "/token && echo LEAKED; echo kept > " + work + "/out; " +
		"echo intrusion > " + staging + "/written && echo WROTE-INPUTS; echo intrusion > " + secrets + "/written && echo WROTE-SECRETS; " +
		"echo $CRATECTL_SCAN_SANDBOX"
	out, err := sandboxedTestCommand(t, []string{staging}, work, "/bin/sh", "-c", script)
	if err != nil && !strings.Contains(out, "visible input") {
		t.Fatal("the sandboxed shell did not run", err, out)
	}
	if !strings.Contains(out, "visible input") || strings.Contains(out, "agent credential") || strings.Contains(out, "LEAKED") ||
		strings.Contains(out, "WROTE-INPUTS") || strings.Contains(out, "WROTE-SECRETS") || !strings.Contains(out, "landlock") {
		t.Fatal("the sandbox did not confine files", out)
	}
	if kept, err := os.ReadFile(filepath.Join(work, "out")); err != nil || string(kept) != "kept\n" {
		t.Fatal("the analyzer could not write its private directory", err, string(kept))
	}
	if landlockABI() < 4 {
		return
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	self, _ := os.Executable()
	out, err = sandboxedTestCommand(t, []string{staging}, work, self, sandboxProbeConnect, "tcp", listener.Addr().String())
	var exit *exec.ExitError
	if err == nil || !errors.As(err, &exit) || exit.ExitCode() != 3 || !strings.Contains(out, "refused") {
		t.Fatal("a sandboxed analyzer connected over TCP", err, out)
	}
	// Unconfined, the same probe connects, so the refusal is the sandbox's.
	cmd := exec.Command(self, sandboxProbeConnect, "tcp", listener.Addr().String())
	if raw, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(raw), "connected") {
		t.Fatal("the unconfined probe could not connect", err, string(raw))
	}
	t.Logf("Landlock ABI %d; UDP restricted: %v", landlockABI(), landlockUDP())
	if !landlockUDP() {
		return
	}
	datagrams, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer datagrams.Close()
	out, err = sandboxedTestCommand(t, []string{staging}, work, self, sandboxProbeConnect, "udp", datagrams.LocalAddr().String())
	if err == nil || !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Fatal("a sandboxed analyzer sent UDP", err, out)
	}
	if raw, err := exec.Command(self, sandboxProbeConnect, "udp", datagrams.LocalAddr().String()).CombinedOutput(); err != nil {
		t.Fatal("the unconfined probe could not send UDP", err, string(raw))
	}
}

// Landlock confines one thread: the launcher confines and execs on the same
// locked thread, so every launch is confined however the Go scheduler moves
// goroutines. A launcher that let exec run on another thread started the
// analyzer unconfined on some launches, as one CI run on amd64 showed.
func TestScannerSandboxConfinesEveryLaunch(t *testing.T) {
	staging, secrets := t.TempDir(), t.TempDir()
	work := filepath.Join(staging, "work")
	if err := os.Mkdir(work, 0700); err != nil || os.WriteFile(filepath.Join(secrets, "token"), []byte("agent credential\n"), 0600) != nil {
		t.Fatal("fixtures", err)
	}
	for launch := range 40 {
		out, _ := sandboxedTestCommand(t, []string{staging}, work, "/bin/sh", "-c", "cat "+secrets+"/token && echo LEAKED; echo intrusion > "+secrets+"/written && echo WROTE-SECRETS; echo $CRATECTL_SCAN_SANDBOX")
		if strings.Contains(out, "agent credential") || strings.Contains(out, "LEAKED") || strings.Contains(out, "WROTE-SECRETS") || !strings.Contains(out, "landlock") {
			t.Fatal("launch", launch, "was not confined", out)
		}
	}
}

// The launcher refuses specifications it cannot apply exactly.
func TestScannerSandboxLauncherRefusesUnclearSpecifications(t *testing.T) {
	for _, args := range [][]string{
		{`{"read":["relative"],"write":[]}`, "--", "/bin/true"},
		{`{"read":["/usr/../etc"],"write":[]}`, "--", "/bin/true"},
		{`{"read":[],"write":[]}`, "/bin/true"},
		{`not json`, "--", "/bin/true"},
		{`{"read":[],"write":[]}`, "--", "true"},
	} {
		if err := runSandbox(args); err == nil {
			t.Fatal("the launcher accepted", args)
		}
	}
}
