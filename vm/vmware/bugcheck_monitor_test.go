// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vmware

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWatchBugcheckBeforeSSHDisconnect(t *testing.T) {
	dir := t.TempDir()
	vmx := filepath.Join(dir, "syzkaller.vmx")
	logPath := filepath.Join(dir, "vmware.log")
	if err := os.WriteFile(logPath, []byte("booting\n"), 0600); err != nil {
		t.Fatal(err)
	}
	inst := &instance{vmx: vmx, closed: make(chan bool), bugcheckBase: snapshotVMwareLog(vmx)}
	sshErrors := make(chan error)
	result := inst.watchBugchecks(sshErrors, time.Millisecond)
	if err := os.WriteFile(logPath, []byte("booting\nWinBSOD: Synthetic MSR[0x40000100] 0x50\n"), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("VMware bugcheck was reported as normal exit")
		}
	case <-time.After(time.Second):
		t.Fatal("VMware bugcheck was not detected while SSH remained open")
	}
}

func TestOldBugcheckDoesNotCrashReusedClone(t *testing.T) {
	dir := t.TempDir()
	vmx := filepath.Join(dir, "syzkaller.vmx")
	logPath := filepath.Join(dir, "vmware.log")
	oldLog := []byte("WinBSOD: Synthetic MSR[0x40000100] 0x50\nrebooted\n")
	if err := os.WriteFile(logPath, oldLog, 0600); err != nil {
		t.Fatal(err)
	}
	baseline := snapshotVMwareLog(vmx)
	if hasVMwareBugcheckSince(vmx, baseline) {
		t.Fatal("old bugcheck was counted again")
	}
	if err := os.WriteFile(logPath, append(oldLog, []byte("guest running\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	if hasVMwareBugcheckSince(vmx, baseline) {
		t.Fatal("old bugcheck was counted after unrelated log growth")
	}
	if err := os.WriteFile(logPath, append(oldLog, []byte("WinBSOD: Synthetic MSR[0x40000100] 0x50\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	if !hasVMwareBugcheckSince(vmx, baseline) {
		t.Fatal("new bugcheck was missed")
	}
}

func TestBugcheckEvidenceSurvivesVMwareLogRotation(t *testing.T) {
	dir := t.TempDir()
	vmx := filepath.Join(dir, "syzkaller.vmx")
	logPath := filepath.Join(dir, "vmware.log")
	if err := os.WriteFile(logPath, []byte("booting\n"), 0600); err != nil {
		t.Fatal(err)
	}
	inst := &instance{vmx: vmx, bugcheckBase: snapshotVMwareLog(vmx)}
	if err := os.WriteFile(logPath, []byte("booting\nWinBSOD: Synthetic MSR[0x40000100] 0x50\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !inst.captureBugcheck() {
		t.Fatal("new bugcheck was not captured")
	}
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	if got := string(inst.vmwareBugcheckEvidence()); got != "BUGCHECK_CODE: 0x50\n" {
		t.Fatalf("lost bugcheck after log rotation: %q", got)
	}
}

func TestBugcheckEvidenceReadsFaultingInstructionAfterInitialDetection(t *testing.T) {
	dir := t.TempDir()
	vmx := filepath.Join(dir, "syzkaller.vmx")
	logPath := filepath.Join(dir, "vmware.log")
	if err := os.WriteFile(logPath, []byte("booting\n"), 0600); err != nil {
		t.Fatal(err)
	}
	inst := &instance{vmx: vmx, bugcheckBase: snapshotVMwareLog(vmx)}
	initial := "booting\nWinBSOD: Synthetic MSR[0x40000100] 0x50\n"
	if err := os.WriteFile(logPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	if !inst.captureBugcheck() {
		t.Fatal("bugcheck was not captured")
	}
	full := initial + "WinBSOD: Synthetic MSR[0x40000103] 0xfffff80311111410\n"
	if err := os.WriteFile(logPath, []byte(full), 0600); err != nil {
		t.Fatal(err)
	}
	if got := string(inst.CrashBugcheckEvidence()); got !=
		"BUGCHECK_CODE: 0x50\nBUGCHECK_P3: 0xfffff80311111410\n" {
		t.Fatalf("faulting instruction was not read: %q", got)
	}
}
