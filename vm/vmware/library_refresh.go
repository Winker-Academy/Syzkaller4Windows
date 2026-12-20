// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vmware

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/syzkaller/pkg/osutil"
)

// Workstation keeps its library in memory and writes it again on exit. To
// remove clone entries from an open UI, let it exit, prune the saved library,
// and start it again. The vmware-vmx processes are separate from the UI.
func refreshWorkstationLibrary(workdir string) error {
	pids, err := workstationGUIProcesses("/proc", os.Geteuid())
	if err != nil {
		return err
	}
	if len(pids) == 0 {
		return pruneInventory(workdir)
	}
	guiEnv := os.Environ()
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		guiEnv = append(guiEnv, workstationSessionEnv("/proc", pids[0])...)
	}
	if !hasDisplay(guiEnv) {
		return fmt.Errorf("cannot reopen VMware Workstation without a graphical session")
	}
	if err := waitForNoRunningVMs(30*time.Second, 2*time.Second, func() ([]byte, error) {
		return osutil.RunCmd(20*time.Second, "", "vmrun", "-T", "ws", "list")
	}); err != nil {
		return err
	}
	for _, pid := range pids {
		process, err := os.FindProcess(pid)
		if err != nil {
			return err
		}
		if err := process.Signal(syscall.SIGTERM); err != nil && err != syscall.ESRCH {
			return fmt.Errorf("failed to close VMware Workstation UI: %w", err)
		}
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		remaining, err := workstationGUIProcesses("/proc", os.Geteuid())
		if err != nil {
			return err
		}
		if len(remaining) == 0 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	remaining, err := workstationGUIProcesses("/proc", os.Geteuid())
	if err != nil {
		return err
	}
	if len(remaining) != 0 {
		return fmt.Errorf("VMware Workstation UI did not close; library refresh skipped")
	}
	if err := pruneInventory(workdir); err != nil {
		return err
	}
	cmd := exec.Command("vmware")
	cmd.Env = guiEnv
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to reopen VMware Workstation: %w", err)
	}
	return cmd.Process.Release()
}

func waitForNoRunningVMs(maxWait, retryDelay time.Duration, list func() ([]byte, error)) error {
	deadline := time.Now().Add(maxWait)
	for {
		output, err := list()
		if err != nil {
			return fmt.Errorf("cannot check running VMs before refreshing Workstation: %w", err)
		}
		if strings.Contains(string(output), "Total running VMs: 0") {
			return nil
		}
		if time.Now().Add(retryDelay).After(deadline) {
			return fmt.Errorf("Workstation library still has running VMs; GUI refresh skipped")
		}
		time.Sleep(retryDelay)
	}
}

func hasDisplay(env []string) bool {
	for _, entry := range env {
		if (strings.HasPrefix(entry, "DISPLAY=") && len(entry) > len("DISPLAY=")) ||
			(strings.HasPrefix(entry, "WAYLAND_DISPLAY=") && len(entry) > len("WAYLAND_DISPLAY=")) {
			return true
		}
	}
	return false
}

func workstationSessionEnv(procRoot string, pid int) []string {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "environ"))
	if err != nil {
		return nil
	}
	allowed := map[string]bool{
		"DISPLAY": true, "WAYLAND_DISPLAY": true, "XAUTHORITY": true,
		"DBUS_SESSION_BUS_ADDRESS": true, "XDG_RUNTIME_DIR": true, "XDG_SESSION_TYPE": true,
	}
	var env []string
	for _, entry := range bytes.Split(data, []byte{0}) {
		parts := bytes.SplitN(entry, []byte{'='}, 2)
		if len(parts) == 2 && allowed[string(parts[0])] {
			env = append(env, string(entry))
		}
	}
	return env
}

func workstationGUIProcesses(procRoot string, uid int) ([]int, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		path := filepath.Join(procRoot, entry.Name())
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(stat.Uid) != uid {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(path, "comm"))
		if err != nil || strings.TrimSpace(string(comm)) != "vmware" {
			continue
		}
		pids = append(pids, pid)
	}
	return pids, nil
}
