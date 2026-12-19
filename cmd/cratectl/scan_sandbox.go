// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

// The scan agent runs each external analyzer (osv-scanner, syft, gitleaks,
// govulncheck, Bandit) under an operating-system sandbox where the platform
// offers one: on Linux, Landlock (ADR 0181). The agent re-executes itself as
// a launcher that confines itself and then executes the analyzer, which
// inherits the confinement. The analyzer may read system directories, its
// own installation and the agent's staged inputs, may write only its private
// work directory, and, from Landlock ABI 4, may make no TCP connection.
const sandboxCommand = "__scan-sandbox"

// sandboxSpec is the launcher's confinement: absolute paths beneath which
// the analyzer may list directories, may read (and execute), and may write.
type sandboxSpec struct {
	List  []string `json:"list,omitempty"`
	Read  []string `json:"read"`
	Write []string `json:"write"`
}

type sandboxPolicy struct {
	self string
	abi  int
}

// agentSandbox is the scan agent's policy for this run, nil when analyzers
// run without an operating-system sandbox.
var agentSandbox *sandboxPolicy

// systemReadPaths are the system directories and devices analyzers need for
// their runtimes and configuration; the agent's home, credentials and other
// users' data are outside them.
var systemReadPaths = []string{"/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin", "/etc", "/dev/urandom", "/dev/zero",
	"/sys/kernel/mm/transparent_hugepage"}

// newSandboxPolicy applies the agent's --sandbox mode: auto confines
// analyzers where Landlock is available, required refuses to run without it
// and off runs them unconfined. It returns the isolation to record.
func newSandboxPolicy(mode string) (*sandboxPolicy, string, error) {
	switch mode {
	case "off":
		return nil, "", nil
	case "auto", "required":
	default:
		return nil, "", errors.New("choose --sandbox auto, required or off")
	}
	abi := landlockABI()
	if abi < 1 {
		if mode == "required" {
			return nil, "", errors.New("the scan agent's sandbox needs Linux with Landlock")
		}
		return nil, "", nil
	}
	self, err := os.Executable()
	if err == nil {
		self, err = filepath.EvalSymlinks(self)
	}
	if err != nil {
		return nil, "", errors.New("cannot locate the cratectl binary for the sandbox launcher")
	}
	isolation := fmt.Sprintf("; Landlock ABI %d: analyzers read only system directories, their own installation and the staged inputs, and write only their private directory", abi)
	switch {
	case landlockUDP():
		isolation += ", with no TCP connections or UDP traffic"
	case abi >= 4:
		isolation += ", with no TCP connections"
	}
	return &sandboxPolicy{self: self, abi: abi}, isolation, nil
}

// scannerCommand builds the command for one analyzer, through the sandbox
// launcher when the agent confines analyzers. The analyzer may read inputs
// (such as the staged databases) and write only work, its private directory.
func scannerCommand(ctx context.Context, program string, inputs []string, work string, args ...string) *exec.Cmd {
	return confinedCommand(ctx, nil, program, inputs, work, args...)
}

// confinedCommand is scannerCommand for an analyzer that must also list
// directories beneath list; it still reads file contents only as
// scannerCommand allows. osv-scanner opens the filesystem root and walks
// down to its input, so it lists directory names beneath /.
func confinedCommand(ctx context.Context, list []string, program string, inputs []string, work string, args ...string) *exec.Cmd {
	if agentSandbox == nil {
		return exec.CommandContext(ctx, program, args...)
	}
	read := append(append(append([]string{}, inputs...), systemReadPaths...), programPrefixes(program)...)
	spec := sandboxSpec{List: list, Read: read, Write: []string{work, "/dev/null"}}
	encoded, _ := json.Marshal(spec)
	return exec.CommandContext(ctx, agentSandbox.self, append([]string{sandboxCommand, string(encoded), "--", program}, args...)...)
}

// programPrefixes is what running a program reads: its directory, and for a
// script its installation (such as a virtual environment) and its
// interpreter's installation.
func programPrefixes(program string) []string {
	resolved, err := filepath.EvalSymlinks(program)
	if err != nil {
		return []string{filepath.Dir(program)}
	}
	out := []string{filepath.Dir(resolved)}
	f, err := os.Open(resolved)
	if err != nil {
		return out
	}
	head := make([]byte, 512)
	n, _ := f.Read(head)
	f.Close()
	line, _, _ := bytes.Cut(head[:n], []byte("\n"))
	interpreter, ok := bytes.CutPrefix(line, []byte("#!"))
	if !ok {
		return out
	}
	out = append(out, filepath.Dir(filepath.Dir(resolved)))
	if fields := strings.Fields(string(interpreter)); len(fields) > 0 && filepath.IsAbs(fields[0]) {
		if real, err := filepath.EvalSymlinks(fields[0]); err == nil {
			out = append(out, filepath.Dir(filepath.Dir(real)))
		}
	}
	return out
}

// runSandbox is the launcher: SPEC -- PROGRAM ARGS. It confines itself as
// SPEC states and executes the program, which inherits the confinement.
func runSandbox(args []string) error {
	if len(args) < 3 || args[1] != "--" {
		return errors.New("usage: cratectl " + sandboxCommand + " SPEC -- PROGRAM [ARGS]")
	}
	var spec sandboxSpec
	if err := json.Unmarshal([]byte(args[0]), &spec); err != nil {
		return errors.New("the sandbox specification is unreadable")
	}
	for _, p := range append(append(append([]string{args[2]}, spec.List...), spec.Read...), spec.Write...) {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return errors.New("the sandbox specification names a path that is not absolute and clean")
		}
	}
	// Landlock confines only the calling thread, and exec keeps the domain
	// of the thread that calls it: confinement and exec run on one locked
	// thread, never unlocked since exec replaces the process. Should the
	// launcher ever reach exec on another thread, it refuses to start the
	// analyzer unconfined.
	runtime.LockOSThread()
	confined := currentThread()
	if err := restrictSelf(spec); err != nil {
		return fmt.Errorf("cannot confine the analyzer: %w", err)
	}
	if currentThread() != confined {
		return errors.New("cannot confine the analyzer: it would start on a thread the sandbox does not confine")
	}
	return syscall.Exec(args[2], args[2:], os.Environ())
}
