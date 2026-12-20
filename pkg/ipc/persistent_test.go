// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package ipc_test

import (
	"encoding/binary"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/google/syzkaller/pkg/ipc"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/sys/targets"
)

// This helper speaks the Windows pipe protocol so the host can verify process reuse
// without requiring Windows or a VM. Executor state reset is checked in the guest.
func TestPersistentExecutorHelper(t *testing.T) {
	if os.Getenv("SYZ_PERSISTENT_TEST_HELPER") != "1" {
		return
	}
	if len(os.Args) < 3 || os.Args[len(os.Args)-1] != "-persistent" {
		os.Exit(2)
	}
	status := uint32(0x50525354)
	if os.Getenv("SYZ_PERSISTENT_TEST_OLD") == "1" {
		status = 0
	}
	for i := 0; i < 64; i++ {
		var req struct {
			Magic, EnvFlags, ExecFlags, PID, SyscallTimeoutMS, ProgramTimeoutMS, SlowdownScale, ProgSize uint64
		}
		if binary.Read(os.Stdin, binary.LittleEndian, &req) != nil || req.Magic != 0xbadc0ffeebadface ||
			req.ExecFlags&uint64(ipc.FlagThreaded) != 0 {
			os.Exit(3)
		}
		if _, err := io.CopyN(io.Discard, os.Stdin, int64(req.ProgSize)); err != nil {
			os.Exit(4)
		}
		if err := binary.Write(os.Stdout, binary.LittleEndian, struct{ Magic, Done, Status uint32 }{
			Magic: 0xbadf00d, Done: 1, Status: status,
		}); err != nil {
			os.Exit(5)
		}
	}
	os.Exit(0)
}

func TestPersistentExecutorRecyclesAfterBatch(t *testing.T) {
	t.Setenv("SYZ_PERSISTENT_TEST_HELPER", "1")
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ipc.Config{
		Executor:          os.Args[0] + " -test.run=^TestPersistentExecutorHelper$",
		UsePersistentExec: true,
		Timeouts:          targets.Get(targets.TestOS, targets.TestArch64).Timeouts(1),
	}
	env, err := ipc.MakeEnv(cfg, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	defer env.Close()
	p := &prog.Prog{Target: target}
	for i := 0; i < 65; i++ {
		_, info, hanged, err := env.Exec(&ipc.ExecOpts{Flags: ipc.FlagThreaded}, p)
		if err != nil || hanged || info == nil {
			t.Fatalf("execution %d: info=%v hanged=%v err=%v", i, info, hanged, err)
		}
	}
	if env.StatExecs != 65 || env.StatRestarts != 2 {
		t.Fatalf("executions=%d restarts=%d, want 65 and 2", env.StatExecs, env.StatRestarts)
	}
}

func TestPersistentExecutorRejectsOldBinary(t *testing.T) {
	t.Setenv("SYZ_PERSISTENT_TEST_HELPER", "1")
	t.Setenv("SYZ_PERSISTENT_TEST_OLD", "1")
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ipc.Config{
		Executor:          os.Args[0] + " -test.run=^TestPersistentExecutorHelper$",
		UsePersistentExec: true,
		Timeouts:          targets.Get(targets.TestOS, targets.TestArch64).Timeouts(1),
	}
	env, err := ipc.MakeEnv(cfg, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	defer env.Close()
	_, _, _, err = env.Exec(&ipc.ExecOpts{}, &prog.Prog{Target: target})
	if err == nil || !strings.Contains(err.Error(), "rebuild syz-executor.exe") {
		t.Fatalf("expected old executor error, got %v", err)
	}
}
