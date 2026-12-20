// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadCrashWithCompactArtifacts(t *testing.T) {
	workdir := t.TempDir()
	id := "0123456789012345678901234567890123456789"
	dir := filepath.Join(workdir, "crashes", id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"description":   "lost connection to test machine\n",
		"analysis0.txt": "VM-2\nFAULTING_IP: ffff\n",
		"lastprog0":     "DeviceIoControl$example(0x0, 0x0)\n",
		"dump0.dmp":     "dump",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	crash := readCrash(workdir, id, nil, time.Time{}, true)
	if crash == nil || crash.Count != 1 || len(crash.Crashes) != 1 {
		t.Fatalf("compact crash not indexed: %+v", crash)
	}
	entry := crash.Crashes[0]
	if entry.VM != "VM-2" || entry.Log != "" || entry.Dump == "" || entry.Analysis == "" || entry.Program == "" {
		t.Fatalf("compact crash entry: %+v", entry)
	}
}

func TestReadCrashWithProgramOnly(t *testing.T) {
	workdir := t.TempDir()
	id := "0123456789012345678901234567890123456789"
	dir := filepath.Join(workdir, "crashes", id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"description": "VM connection lost (bugcheck not confirmed)\n",
		"lastprog0":   "GetCurrentProcess()\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	crash := readCrash(workdir, id, nil, time.Time{}, true)
	if crash == nil || crash.Count != 1 || len(crash.Crashes) != 1 {
		t.Fatalf("program-only crash not indexed: %+v", crash)
	}
	entry := crash.Crashes[0]
	if entry.Program != "GetCurrentProcess()\n" || entry.Analysis != "" || entry.Dump != "" || entry.Time.IsZero() {
		t.Fatalf("program-only crash entry: %+v", entry)
	}
}

func TestReadCrashWithExecutionLog(t *testing.T) {
	workdir := t.TempDir()
	id := "0123456789012345678901234567890123456789"
	dir := filepath.Join(workdir, "crashes", id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"description":          "Windows bugcheck 0x50\n",
		"log0":                 "12:00:00 executing program 0:\nGetCurrentProcess()\n",
		"repro.candidate.prog": "GetCurrentProcess()\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	crash := readCrash(workdir, id, nil, time.Time{}, true)
	if crash == nil || len(crash.Crashes) != 1 || crash.PreliminaryRepro == "" || crash.Crashes[0].Log == "" ||
		crash.Crashes[0].LastProg != "" || crash.Crashes[0].Time.IsZero() {
		t.Fatalf("execution log crash entry: %+v", crash)
	}
}
