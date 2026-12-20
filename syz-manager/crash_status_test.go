// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/syzkaller/pkg/hash"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/pkg/repro"
	"github.com/google/syzkaller/prog"
)

func TestWindowsDumpClassificationKeepsASLROutOfBucket(t *testing.T) {
	first := []byte("BUGCHECK_CODE:  50\r\nSYMBOL_NAME:  ExampleDrv+1410\r\nBUGCHECK_P3: fffff8036e201410\r\n")
	second := []byte("BUGCHECK_CODE:  50\r\nSYMBOL_NAME:  ExampleDrv+1410\r\nBUGCHECK_P3: fffff80299991410\r\n")
	a := classifyWindowsDump([]byte("dump"), first)
	b := classifyWindowsDump([]byte("dump"), second)
	if !a.confirmed || a.title != "Windows bugcheck 0x50 at ExampleDrv+1410" || a.title != b.title {
		t.Fatalf("unstable crash buckets: %+v, %+v", a, b)
	}
	if !strings.Contains(a.summary, "0xfffff8036e201410") {
		t.Fatalf("faulting instruction missing from summary: %q", a.summary)
	}
	if evidence := classifyWindowsDump(nil, first); !evidence.confirmed || evidence.title != a.title {
		t.Fatalf("VMware bugcheck evidence was lost without a dump: %+v", evidence)
	}
	if fallback := classifyWindowsDump(nil, nil); fallback.confirmed {
		t.Fatalf("connection loss without bugcheck was confirmed: %+v", fallback)
	}
	fast := classifyWindowsDump([]byte("dump"), []byte("BUGCHECK_CODE: 0x50\nBUGCHECK_P3: 0xfffff8073b961415\n"))
	if fast.title != "Windows bugcheck 0x50 at page offset 0x415" ||
		!strings.Contains(fast.summary, "0xfffff8073b961415") {
		t.Fatalf("unsymbolized VMware bugcheck: %+v", fast)
	}
}

func TestSameWindowsBugcheckAcrossASLR(t *testing.T) {
	expected := []byte("BUGCHECK_CODE: 0x50\nBUGCHECK_P3: 0xfffff80311111410\n")
	if !sameWindowsBugcheck(expected,
		[]byte("BUGCHECK_CODE: 0x50\nBUGCHECK_P3: 0xfffff80522222410\n")) {
		t.Fatal("same fault offset was rejected after ASLR")
	}
	if sameWindowsBugcheck(expected,
		[]byte("BUGCHECK_CODE: 0x50\nBUGCHECK_P3: 0xfffff805222223e0\n")) {
		t.Fatal("different fault offset was accepted")
	}
	if sameWindowsBugcheck(expected, []byte("BUGCHECK_CODE: 0x50\n")) {
		t.Fatal("missing instruction was accepted")
	}
}

func TestConfirmedReproSavedImmediately(t *testing.T) {
	target, err := prog.GetTarget("windows", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	program, err := target.Deserialize([]byte("GetCurrentProcess()\n"), prog.NonStrict)
	if err != nil {
		t.Fatal(err)
	}
	mgr := &Manager{crashdir: t.TempDir()}
	title := "Windows bugcheck 0x50 at ExampleDrv+1415"
	mgr.saveConfirmedRepro(title, &repro.Result{Prog: program})
	path := filepath.Join(mgr.crashdir, hash.String([]byte(title)), "repro.prog")
	data, err := os.ReadFile(path)
	if err != nil || !strings.HasPrefix(string(data), "# {Threaded:") ||
		!strings.Contains(string(data), "Repro:false") ||
		!strings.Contains(string(data), "GetCurrentProcess()") {
		t.Fatalf("confirmed reproducer was not saved: %q, %v", data, err)
	}
}

func TestCleanWindowsReproLog(t *testing.T) {
	raw := []byte("** WARNING: SSH warning\n" +
		"2026/12/20 03:25:04 parsed 1 programs\n" +
		"2026/12/20 03:25:04 code coverage : support is not implemented in syzkaller\n" +
		"2026/12/20 03:25:12 executing program 0:\n" +
		"r0 = CreateFileA$example(0x0)\n" +
			"DeviceIoControl$example(r0)\n" +
		"2026/12/20 03:25:13 crash: lost connection to test machine\n")
	want := "executing program 0:\n" +
		"r0 = CreateFileA$example(0x0)\n" +
			"DeviceIoControl$example(r0)\n" +
		"crash: lost connection to test machine"
	if got := string(cleanWindowsReproLog(raw)); got != want {
		t.Fatalf("cleaned repro log:\n%s\nwant:\n%s", got, want)
	}
}

func TestSaveConfirmedAndUnconfirmedWindowsEvents(t *testing.T) {
	cfg := &mgrconfig.Config{}
	cfg.TargetOS = "windows"
	cfg.Type = "vmware"
	cfg.MaxCrashLogs = 2
	reporter, err := report.NewReporter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	target, err := prog.GetTarget("windows", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	workdir := t.TempDir()
	mgr := &Manager{cfg: cfg, reporter: reporter, target: target,
		crashdir: filepath.Join(workdir, "crashes"), stats: &Stats{}, crashTypes: make(map[string]bool)}
	confirmed := &Crash{vmIndex: 1, Report: &report.Report{Title: lostVMConnection},
		dump: []byte("dump"), analysis: []byte("BUGCHECK_CODE: 50\nSYMBOL_NAME: ExampleDrv+1410\n")}
	_, _, confirmed.status = mgr.collectCrashEvidence(1, confirmed.Report, func() ([]byte, []byte, error) {
		return confirmed.dump, confirmed.analysis, nil
	})
	if mgr.saveCrash(confirmed) {
		t.Fatal("unexpected reproduction request")
	}
	if mgr.stats.crashes.get() != 1 {
		t.Fatalf("confirmed crash counted twice: %d", mgr.stats.crashes.get())
	}
	confirmedDir := filepath.Join(mgr.crashdir, hash.String([]byte(confirmed.effectiveTitle())))
	if _, err := os.Stat(filepath.Join(confirmedDir, "dump0.dmp")); err != nil {
		t.Fatalf("confirmed dump was not saved: %v", err)
	}
	if _, err := os.Stat(filepath.Join(confirmedDir, "log0")); err != nil {
		t.Fatalf("confirmed crash log was not saved: %v", err)
	}
	unconfirmed := &Crash{vmIndex: 0, Report: &report.Report{Title: lostVMConnection,
		Output: []byte("12:00:00 executing program 0:\nGetCurrentProcess()\n")}}
	_, _, unconfirmed.status = mgr.collectCrashEvidence(0, unconfirmed.Report, func() ([]byte, []byte, error) {
		return nil, nil, nil
	})
	mgr.saveCrash(unconfirmed)
	if mgr.stats.crashes.get() != 2 || mgr.stats.connectionLosses.get() != 1 {
		t.Fatalf("counts after unconfirmed loss: crashes=%d losses=%d",
			mgr.stats.crashes.get(), mgr.stats.connectionLosses.get())
	}
	unconfirmedDir := filepath.Join(mgr.crashdir, hash.String([]byte(unconfirmed.effectiveTitle())))
	if _, err := os.Stat(filepath.Join(unconfirmedDir, "description")); err != nil {
		t.Fatalf("unconfirmed event was not saved separately: %v", err)
	}
	crashLog, err := os.ReadFile(filepath.Join(unconfirmedDir, "log0"))
	if err != nil || len(target.ParseLog(crashLog)) != 1 {
		t.Fatalf("reproducible log missing from no-dump crash: %q, %v", crashLog, err)
	}
	if _, err := os.Stat(filepath.Join(unconfirmedDir, "lastprog0")); !os.IsNotExist(err) {
		t.Fatalf("unexpected lastprog file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(unconfirmedDir, "analysis0.txt")); !os.IsNotExist(err) {
		t.Fatalf("unexpected no-dump analysis file: %v", err)
	}
}

func TestCrashAnalysisPendingAndFinalCounters(t *testing.T) {
	cfg := &mgrconfig.Config{}
	cfg.TargetOS = "windows"
	cfg.Type = "vmware"
	mgr := &Manager{
		cfg:        cfg,
		stats:      &Stats{},
		crashTypes: make(map[string]bool),
	}
	first := make(chan struct{})
	second := make(chan struct{})
	done := make(chan crashStatus, 2)
	rep := &report.Report{Title: lostVMConnection}
	go func() {
		_, _, status := mgr.collectCrashEvidence(0, rep, func() ([]byte, []byte, error) {
			<-first
			return []byte("dump"), []byte("BUGCHECK_CODE: 50\nSYMBOL_NAME: ExampleDrv+1410\n"), nil
		})
		done <- status
	}()
	go func() {
		_, _, status := mgr.collectCrashEvidence(1, rep, func() ([]byte, []byte, error) {
			<-second
			return nil, nil, errors.New("no dump")
		})
		done <- status
	}()
	deadline := time.Now().Add(time.Second)
	for mgr.stats.crashPending.get() != 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := mgr.stats.crashPending.get(); got != 2 || mgr.stats.crashes.get() != 2 {
		t.Fatalf("during analysis: pending=%d crashes=%d", got, mgr.stats.crashes.get())
	}
	close(first)
	close(second)
	a, b := <-done, <-done
	if a.confirmed == b.confirmed || mgr.stats.crashPending.get() != 0 ||
		mgr.stats.crashes.get() != 2 || mgr.stats.connectionLosses.get() != 1 ||
		mgr.stats.crashTypes.get() != 1 {
		t.Fatalf("final status: %+v %+v, pending=%d crashes=%d losses=%d types=%d",
			a, b, mgr.stats.crashPending.get(), mgr.stats.crashes.get(),
			mgr.stats.connectionLosses.get(), mgr.stats.crashTypes.get())
	}
}
