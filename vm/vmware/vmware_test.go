// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vmware

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/google/syzkaller/vm/vmimpl"
)

func TestGuestIPWaitStopsOnBootBugcheck(t *testing.T) {
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "vmrun"), []byte("#!/bin/sh\nexec /bin/sleep 30\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	dir := t.TempDir()
	vmx := filepath.Join(dir, "syzkaller.vmx")
	logPath := filepath.Join(dir, "vmware.log")
	if err := os.WriteFile(logPath, []byte("booting\n"), 0600); err != nil {
		t.Fatal(err)
	}
	inst := &instance{vmx: vmx, bugcheckBase: snapshotVMwareLog(vmx)}
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = os.WriteFile(logPath, []byte("booting\nWinBSOD: Synthetic MSR[0x40000100] 0x5c\n"), 0600)
	}()
	start := time.Now()
	_, err := inst.waitGuestIPWithBugcheck(5 * time.Second)
	if err == nil || !strings.Contains(err.Error(), "0x5c") {
		t.Fatalf("boot bugcheck was not surfaced: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("boot bugcheck detection took %v", time.Since(start))
	}
}

func TestPrepareCrashDumpWaitsForSSH(t *testing.T) {
	binDir := t.TempDir()
	marker := filepath.Join(binDir, "attempts")
	ssh := `#!/bin/sh
count=0
if [ -f "$VMRUN_TEST_MARKER" ]; then count=$(cat "$VMRUN_TEST_MARKER"); fi
count=$((count + 1))
printf '%s' "$count" > "$VMRUN_TEST_MARKER"
if [ "$count" -lt 3 ]; then
  echo 'ssh: connect to host 192.0.2.10 port 22: Connection refused' >&2
  exit 255
fi
`
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(ssh), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VMRUN_TEST_MARKER", marker)
	inst := &instance{sshuser: "admin", ipAddr: "192.0.2.10"}
	if err := inst.prepareCrashDumpWithRetry(time.Second, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	attempts, err := os.ReadFile(marker)
	if err != nil || string(attempts) != "3" {
		t.Fatalf("SSH attempts=%q, err=%v", attempts, err)
	}
}

func TestReuseConfirmedCrashClone(t *testing.T) {
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	root := t.TempDir()
	vmx := filepath.Join(root, "instance-0", "123", "syzkaller.vmx")
	if err := os.MkdirAll(filepath.Dir(vmx), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vmx, []byte("config"), 0600); err != nil {
		t.Fatal(err)
	}
	refreshLibrary := false
	pool := &Pool{cfg: &Config{ReuseAfterCrash: true, RefreshLibrary: &refreshLibrary}, env: &vmimpl.Env{Workdir: root}}
	inst := &instance{index: 0, pool: pool, cfg: pool.cfg, vmx: vmx,
		ipAddr: "192.0.2.10", sshuser: "admin", reuseReady: true,
		closed: make(chan bool), forwardPort: 1234}
	oldClosed := inst.closed
	inst.Close()
	select {
	case <-oldClosed:
	default:
		t.Fatal("old run was not closed")
	}
	if pool.reusable[0] != inst {
		t.Fatal("clone was not cached")
	}
	newWorkdir := filepath.Join(root, "instance-0", "456")
	if err := os.MkdirAll(newWorkdir, 0700); err != nil {
		t.Fatal(err)
	}
	got, err := pool.Create(newWorkdir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got != inst || inst.InstanceWorkdir() != filepath.Join(root, "instance-0") ||
		inst.forwardPort != 0 || inst.closed == oldClosed {
		t.Fatalf("clone reuse did not reset the instance: %#v", inst)
	}
	if _, err := os.Stat(vmx); err != nil {
		t.Fatalf("reused clone was removed: %v", err)
	}
	if _, err := os.Stat(newWorkdir); !os.IsNotExist(err) {
		t.Fatalf("unused workdir remains: %v", err)
	}
	vmrun := "#!/bin/sh\nif [ \"$3\" = deleteVM ]; then rm -rf \"$(dirname \"$4\")\"; fi\n"
	if err := os.WriteFile(filepath.Join(binDir, "vmrun"), []byte(vmrun), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "instance-0", ".pid"), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	if err := pool.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(vmx); !os.IsNotExist(err) {
		t.Fatalf("reused clone remains after cleanup: %v", err)
	}
}

func TestPrepareCrashDumpStopsOnAuthenticationFailure(t *testing.T) {
	binDir := t.TempDir()
	marker := filepath.Join(binDir, "attempts")
	ssh := "#!/bin/sh\necho attempt >> \"$VMRUN_TEST_MARKER\"\necho 'Permission denied (publickey)' >&2\nexit 255\n"
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(ssh), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VMRUN_TEST_MARKER", marker)
	inst := &instance{sshuser: "admin", ipAddr: "192.0.2.10"}
	if err := inst.prepareCrashDumpWithRetry(time.Second, time.Millisecond); err == nil {
		t.Fatal("expected authentication failure")
	}
	attempts, err := os.ReadFile(marker)
	if err != nil || strings.Count(string(attempts), "attempt") != 1 {
		t.Fatalf("SSH attempts=%q, err=%v", attempts, err)
	}
}

func TestPrepareCrashDumpCancelsRetry(t *testing.T) {
	binDir := t.TempDir()
	ssh := "#!/bin/sh\necho 'Connection refused' >&2\nexit 255\n"
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(ssh), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	ctx, cancel := context.WithCancel(context.Background())
	inst := &instance{sshuser: "admin", ipAddr: "192.0.2.10", setupContext: ctx}
	done := make(chan error, 1)
	go func() { done <- inst.prepareCrashDumpWithRetry(time.Minute, time.Minute/2) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SSH retry did not stop on shutdown")
	}
}

func TestPowerShellEncoding(t *testing.T) {
	script := "Write-Output 'é'"
	encoded, err := base64.StdEncoding.DecodeString(encodePowerShell(script))
	if err != nil {
		t.Fatal(err)
	}
	chars := make([]uint16, len(encoded)/2)
	for i := range chars {
		chars[i] = binary.LittleEndian.Uint16(encoded[i*2:])
	}
	if got := string(utf16.Decode(chars)); got != script {
		t.Fatalf("encoded script: got %q, want %q", got, script)
	}
}

func TestCollectCrashDumpAndAnalysis(t *testing.T) {
	binDir := t.TempDir()
	marker := filepath.Join(binDir, "dump-read")
	vmrun := "#!/bin/sh\nif [ \"$3\" = getGuestIPAddress ]; then echo 192.0.2.10; fi\n"
	ssh := `#!/bin/sh
if [ -e "$VMRUN_TEST_MARKER" ]; then
  echo 'SYZ_ANALYSIS=YWRkcmVzczogMHhmZmZmCg=='
else
  touch "$VMRUN_TEST_MARKER"
  echo 'SYZ_DUMP=ZHVtcA=='
fi
`
	for name, data := range map[string]string{"vmrun": vmrun, "ssh": ssh} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VMRUN_TEST_MARKER", marker)
	inst := &instance{cfg: &Config{CollectCrashDump: true, KDPath: `C:\Debuggers\kd.exe`},
		vmx: "clone.vmx", sshuser: "admin", ipAddr: "192.0.2.10"}
	dump, analysis, err := inst.CollectCrash()
	if err != nil {
		t.Fatal(err)
	}
	if string(dump) != "dump" || string(analysis) != "address: 0xffff\n" {
		t.Fatalf("dump=%q analysis=%q", dump, analysis)
	}
}

func TestCollectCrashDumpWithoutBlockingOnKD(t *testing.T) {
	binDir := t.TempDir()
	marker := filepath.Join(binDir, "ssh-count")
	vmx := filepath.Join(binDir, "syzkaller.vmx")
	vmwareLog := "2026-12-19T16:30:05Z WinBSOD: Synthetic MSR[0x40000100] 0x50\n" +
		"2026-12-19T16:30:05Z WinBSOD: Synthetic MSR[0x40000103] 0xfffff8073b961415\n"
	for name, data := range map[string]string{
		"vmrun": "#!/bin/sh\necho 192.0.2.10\n",
		"ssh":   "#!/bin/sh\necho attempt >> \"$VMRUN_TEST_MARKER\"\necho 'SYZ_DUMP=ZHVtcA=='\n",
	} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(binDir, "vmware.log"), []byte(vmwareLog), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VMRUN_TEST_MARKER", marker)
	analyze := false
	inst := &instance{cfg: &Config{CollectCrashDump: true, AnalyzeCrashDump: &analyze, KDPath: "kd.exe"},
		vmx: vmx, sshuser: "admin", ipAddr: "192.0.2.10"}
	dump, analysis, err := inst.CollectCrash()
	if err != nil || string(dump) != "dump" ||
		!strings.Contains(string(analysis), "BUGCHECK_CODE: 0x50") ||
		!strings.Contains(string(analysis), "BUGCHECK_P3: 0xfffff8073b961415") {
		t.Fatalf("dump=%q analysis=%q err=%v", dump, analysis, err)
	}
	count, err := os.ReadFile(marker)
	if err != nil || strings.Count(string(count), "attempt") != 1 {
		t.Fatalf("KD should not start during fast collection: count=%q err=%v", count, err)
	}
}

func TestShutdownCancelsGuestIPWaitAndDeletesClone(t *testing.T) {
	binDir := t.TempDir()
	marker := filepath.Join(binDir, "waiting")
	script := `#!/bin/sh
case "$3" in
clone)
  mkdir -p "$(dirname "$5")"
  printf 'serial0.fileName = "/tmp/windows"\n' > "$5"
  ;;
getGuestIPAddress)
  touch "$VMRUN_TEST_MARKER"
  exec sleep 30
  ;;
deleteVM)
  rm -f "$4"
  ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "vmrun"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VMRUN_TEST_MARKER", marker)
	pool := &Pool{cfg: &Config{BaseVMX: "base.vmx", Snapshot: "clean"}, env: &vmimpl.Env{}}
	shutdown := make(chan struct{})
	pool.SetShutdown(shutdown)
	workdir := t.TempDir()
	done := make(chan error, 1)
	go func() {
		_, err := pool.Create(workdir, 0)
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("guest IP wait did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(shutdown)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected canceled VM creation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("VM creation did not stop after shutdown")
	}
	vmxs, err := filepath.Glob(filepath.Join(workdir, "*", "syzkaller.vmx"))
	if err != nil || len(vmxs) != 0 {
		t.Fatalf("clone VMX left behind: %v, %v", vmxs, err)
	}
}

func TestCreateCleansUpAfterFailure(t *testing.T) {
	binDir := t.TempDir()
	logPath := filepath.Join(binDir, "vmrun.log")
	script := `#!/bin/sh
printf '%s\n' "$3" >> "$VMRUN_TEST_LOG"
case "$3" in
clone)
  mkdir -p "$(dirname "$5")"
  printf 'serial0.fileName = "/tmp/windows"\n' > "$5"
  ;;
esac
if [ "$3" = "$VMRUN_FAIL_AT" ]; then
  exit 1
fi
`
	if err := os.WriteFile(filepath.Join(binDir, "vmrun"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, test := range []struct {
		name string
		want []string
	}{
		{"clone", []string{"clone", "stop", "deleteVM"}},
		{"start", []string{"clone", "start", "stop", "deleteVM"}},
		{"getGuestIPAddress", []string{"clone", "start", "getGuestIPAddress", "stop", "deleteVM"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("VMRUN_TEST_LOG", logPath)
			t.Setenv("VMRUN_FAIL_AT", test.name)
			workdir := t.TempDir()
			pool := &Pool{cfg: &Config{BaseVMX: "base.vmx", Snapshot: "clean"}, env: &vmimpl.Env{}}
			if _, err := pool.Create(workdir, 0); err == nil {
				t.Fatal("expected VM creation to fail")
			}
			data, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Fields(string(data))
			if strings.Join(got, ",") != strings.Join(test.want, ",") {
				t.Fatalf("vmrun commands: got %v, want %v", got, test.want)
			}
			os.Remove(logPath)
		})
	}
}

func TestCreateAfterTransientStartError(t *testing.T) {
	binDir := t.TempDir()
	logPath := filepath.Join(binDir, "vmrun.log")
	script := `#!/bin/sh
printf '%s\n' "$3" >> "$VMRUN_TEST_LOG"
case "$3" in
clone)
  mkdir -p "$(dirname "$5")"
  printf 'serial0.fileName = "/tmp/windows"\n' > "$5"
  ;;
start)
  printf 'Error: Cannot connect to the virtual machine\n'
  exit 1
  ;;
getGuestIPAddress)
  printf '192.0.2.10\n'
  ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "vmrun"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VMRUN_TEST_LOG", logPath)
	pool := &Pool{cfg: &Config{BaseVMX: "base.vmx", Snapshot: "clean"}, env: &vmimpl.Env{}}
	created, err := pool.Create(t.TempDir(), 0)
	if err != nil {
		t.Fatalf("guest IP became available after start error: %v", err)
	}
	inst := created.(*instance)
	if inst.ipAddr != "192.0.2.10" {
		t.Fatalf("guest IP: got %q", inst.ipAddr)
	}
	inst.Close()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(strings.Fields(string(data)), ","); got != "clone,start,getGuestIPAddress,stop,deleteVM" {
		t.Fatalf("vmrun commands: got %s", got)
	}
}

func TestCleanupStaleVMs(t *testing.T) {
	binDir := t.TempDir()
	logPath := filepath.Join(binDir, "vmrun.log")
	script := "#!/bin/sh\nprintf '%s\\n' \"$3\" >> \"$VMRUN_TEST_LOG\"\n" +
		"if [ \"$3\" = deleteVM ]; then rm -f \"$4\"; fi\n"
	if err := os.WriteFile(filepath.Join(binDir, "vmrun"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VMRUN_TEST_LOG", logPath)
	workdir := t.TempDir()
	vmx := filepath.Join(workdir, "123", "syzkaller.vmx")
	if err := os.Mkdir(filepath.Dir(vmx), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vmx, []byte("vmx"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (&Pool{}).CleanupStaleVMs(workdir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(string(data)); strings.Join(got, ",") != "stop,deleteVM" {
		t.Fatalf("vmrun commands: got %v, want [stop deleteVM]", got)
	}
}

func TestCleanupCurrentProcessClones(t *testing.T) {
	binDir := t.TempDir()
	logPath := filepath.Join(binDir, "vmrun.log")
	script := `#!/bin/sh
printf '%s\n' "$3" >> "$VMRUN_TEST_LOG"
if [ "$3" = deleteVM ]; then
  rm -f "$4"
fi
`
	if err := os.WriteFile(filepath.Join(binDir, "vmrun"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VMRUN_TEST_LOG", logPath)
	t.Setenv("HOME", t.TempDir())
	workdir := t.TempDir()
	instanceDir := filepath.Join(workdir, "instance-0")
	vmx := filepath.Join(instanceDir, "123", "syzkaller.vmx")
	if err := os.MkdirAll(filepath.Dir(vmx), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vmx, []byte("vmx"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(instanceDir, ".pid"), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	pool := &Pool{env: &vmimpl.Env{Workdir: workdir}}
	if err := pool.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(instanceDir); !os.IsNotExist(err) {
		t.Fatalf("clone directory was not removed: %v", err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(strings.Fields(string(data)), ","); got != "stop,deleteVM" {
		t.Fatalf("vmrun commands: got %s", got)
	}
}

func TestClosePreservesCloneWhenDeleteFails(t *testing.T) {
	binDir := t.TempDir()
	script := "#!/bin/sh\nif [ \"$3\" = deleteVM ]; then exit 1; fi\n"
	if err := os.WriteFile(filepath.Join(binDir, "vmrun"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	vmx := filepath.Join(t.TempDir(), "syzkaller.vmx")
	if err := os.WriteFile(vmx, []byte("vmx"), 0600); err != nil {
		t.Fatal(err)
	}
	inst := &instance{vmx: vmx, closed: make(chan bool)}
	inst.Close()
	if inst.CleanupSucceeded() {
		t.Fatal("clone cleanup reported success after deleteVM failed")
	}
	if _, err := os.Stat(vmx); err != nil {
		t.Fatalf("clone VMX was removed after failed cleanup: %v", err)
	}
}

func TestPruneInventoryKeepsBaseVM(t *testing.T) {
	workdir := t.TempDir()
	path := filepath.Join(t.TempDir(), "inventory.vmls")
	base := filepath.Join(t.TempDir(), "base.vmx")
	clone := filepath.Join(workdir, "instance-0", "123", "syzkaller.vmx")
	if err := os.MkdirAll(filepath.Dir(clone), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clone, []byte("vmx"), 0600); err != nil {
		t.Fatal(err)
	}
	data := ".encoding = \"UTF-8\"\n" +
		"vmlist1.config = " + strconv.Quote(base) + "\n" +
		"vmlist1.IsClone = \"FALSE\"\n" +
		"vmlist2.config = " + strconv.Quote(clone) + "\n" +
		"vmlist2.IsClone = \"TRUE\"\n" +
		"index0.id = " + strconv.Quote(clone) + "\n" +
		"index1.id = " + strconv.Quote(base) + "\n" +
		"index.count = \"2\"\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := pruneInventoryFile(path, workdir); err != nil {
		t.Fatal(err)
	}
	active, err := os.ReadFile(path)
	if err != nil || string(active) != data {
		t.Fatalf("active clone inventory changed: err=%v", err)
	}
	if err := os.Remove(clone); err != nil {
		t.Fatal(err)
	}
	if err := pruneInventoryFile(path, workdir); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), clone) || !strings.Contains(string(got), base) ||
		!strings.Contains(string(got), "index0.id = "+strconv.Quote(base)) ||
		!strings.Contains(string(got), "index.count = \"1\"") {
		t.Fatalf("unexpected inventory after pruning:\n%s", got)
	}
}
