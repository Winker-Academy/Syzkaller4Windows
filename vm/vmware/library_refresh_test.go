// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vmware

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestWorkstationGUIProcesses(t *testing.T) {
	root := t.TempDir()
	for pid, comm := range map[string]string{
		"101": "vmware\n",
		"102": "vmware-vmx\n",
		"103": "other\n",
	} {
		dir := filepath.Join(root, pid)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(comm), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := workstationGUIProcesses(root, os.Geteuid())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []int{101}) {
		t.Fatalf("GUI processes: got %v, want [101]", got)
	}
}

func TestWaitForVMwareShutdownBeforeLibraryRefresh(t *testing.T) {
	calls := 0
	err := waitForNoRunningVMs(time.Second, time.Millisecond, func() ([]byte, error) {
		calls++
		if calls == 1 {
			return []byte("Total running VMs: 2\n"), nil
		}
		return []byte("Total running VMs: 0\n"), nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("shutdown wait: calls=%d err=%v", calls, err)
	}
}

func TestWorkstationSessionEnv(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "123")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	data := []byte("DISPLAY=:0\x00XAUTHORITY=/tmp/auth\x00SECRET=private\x00")
	if err := os.WriteFile(filepath.Join(dir, "environ"), data, 0600); err != nil {
		t.Fatal(err)
	}
	env := workstationSessionEnv(root, 123)
	if !reflect.DeepEqual(env, []string{"DISPLAY=:0", "XAUTHORITY=/tmp/auth"}) || !hasDisplay(env) {
		t.Fatalf("session environment: %q", env)
	}
}
