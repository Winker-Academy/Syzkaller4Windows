// Copyright 2020 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vmware

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/config"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/vm/vmimpl"
)

func init() {
	vmimpl.Register("vmware", ctor, false)
}

type Config struct {
	BaseVMX          string `json:"base_vmx"` // location of the base vmx
	Snapshot         string `json:"snapshot"` // stable source snapshot for linked clones
	Count            int    `json:"count"`    // number of VMs to run in parallel
	CollectCrashDump bool   `json:"collect_crash_dump"`
	CrashDumpWaitSec int    `json:"crash_dump_wait_seconds"`
	AnalyzeCrashDump *bool  `json:"analyze_crash_dump"`
	KDPath           string `json:"kd_path"`
	SymbolPath       string `json:"symbol_path"`
	RefreshLibrary   *bool  `json:"refresh_library"`
	ReuseAfterCrash  bool   `json:"reuse_after_crash"`
}

type Pool struct {
	env          *vmimpl.Env
	cfg          *Config
	setupContext context.Context
	reuseMu      sync.Mutex
	reusable     map[int]*instance
}

type instance struct {
	index        int
	pool         *Pool
	reuseReady   bool
	cfg          *Config
	baseVMX      string
	vmx          string
	workdir      string
	ipAddr       string
	closed       chan bool
	bugcheckBase vmwareLogSnapshot
	bugcheckLog  []byte
	debug        bool
	sshuser      string
	sshkey       string
	forwardPort  int
	consolew     io.WriteCloser
	deleted      bool
	setupContext context.Context
}

func (pool *Pool) SetShutdown(shutdown <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	pool.setupContext = ctx
	go func() {
		<-shutdown
		cancel()
	}()
}

func (inst *instance) runSetupCmd(timeout time.Duration, bin string, args ...string) ([]byte, error) {
	ctx := inst.setupContext
	if ctx == nil {
		ctx = context.Background()
	}
	return osutil.Run(timeout, exec.CommandContext(ctx, bin, args...))
}

func ctor(env *vmimpl.Env) (vmimpl.Pool, error) {
	cfg := &Config{}
	if err := config.LoadData(env.Config, cfg); err != nil {
		return nil, err
	}
	if cfg.BaseVMX == "" {
		return nil, fmt.Errorf("config param base_vmx is empty")
	}
	if cfg.Snapshot == "" {
		return nil, fmt.Errorf("config param snapshot is empty")
	}
	snapshots, err := osutil.RunCmd(2*time.Minute, "", "vmrun", "-T", "ws", "listSnapshots", cfg.BaseVMX)
	if err != nil {
		return nil, fmt.Errorf("failed to list snapshots: %w", err)
	}
	foundSnapshot := false
	for _, line := range strings.Split(strings.ReplaceAll(string(snapshots), "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == cfg.Snapshot {
			foundSnapshot = true
			break
		}
	}
	if !foundSnapshot {
		return nil, fmt.Errorf("snapshot %q does not exist", cfg.Snapshot)
	}
	if cfg.Count < 1 || cfg.Count > 128 {
		return nil, fmt.Errorf("invalid config param count: %v, want [1, 128]", cfg.Count)
	}
	if cfg.CrashDumpWaitSec != 0 && (cfg.CrashDumpWaitSec < 30 || cfg.CrashDumpWaitSec > 600) {
		return nil, fmt.Errorf("invalid config param crash_dump_wait_seconds: %v, want [30, 600]", cfg.CrashDumpWaitSec)
	}
	if _, err := exec.LookPath("vmrun"); err != nil {
		return nil, fmt.Errorf("cannot find vmrun")
	}
	if env.Workdir != "" {
		if err := pruneInventory(env.Workdir); err != nil {
			log.Logf(0, "failed to clean VMware inventory: %v", err)
		}
	}
	if env.Debug && cfg.Count > 1 {
		log.Logf(0, "limiting number of VMs from %v to 1 in debug mode", cfg.Count)
		cfg.Count = 1
	}
	pool := &Pool{
		cfg: cfg,
		env: env,
	}
	return pool, nil
}

func (pool *Pool) Count() int {
	return pool.cfg.Count
}

func (pool *Pool) PreserveFailedCreate(workdir string) bool {
	vmxs, _ := filepath.Glob(filepath.Join(workdir, "*", "syzkaller.vmx"))
	return len(vmxs) != 0
}

// Cleanup retries disposal of this manager process's clones after all fuzzing
// goroutines have stopped. Other managers' instance directories are untouched.
func (pool *Pool) Cleanup() error {
	dirs, err := filepath.Glob(filepath.Join(pool.env.Workdir, "instance-*"))
	if err != nil {
		return err
	}
	var firstErr error
	for _, dir := range dirs {
		pid, err := os.ReadFile(filepath.Join(dir, ".pid"))
		if err != nil || strings.TrimSpace(string(pid)) != strconv.Itoa(os.Getpid()) {
			continue
		}
		if err := pool.CleanupStaleVMs(dir); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := os.RemoveAll(dir); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil && pool.cfg != nil && (pool.cfg.RefreshLibrary == nil || *pool.cfg.RefreshLibrary) {
		if err := refreshWorkstationLibrary(pool.env.Workdir); err != nil {
			log.Logf(0, "could not refresh VMware Workstation library: %v", err)
		}
	}
	return firstErr
}

// CleanupStaleVMs runs before the generic temp-dir cleanup discards VMX paths
// left by a manager that was terminated before it could close its instances.
func (pool *Pool) CleanupStaleVMs(workdir string) error {
	vmxs, err := filepath.Glob(filepath.Join(workdir, "*", "syzkaller.vmx"))
	if err != nil {
		return err
	}
	for _, vmx := range vmxs {
		if output, err := osutil.RunCmd(2*time.Minute, "", "vmrun", "-T", "ws", "stop", vmx, "hard"); err != nil && !strings.Contains(string(output), "not powered on") {
			log.Logf(0, "failed to stop stale VMware clone %v: %v", vmx, err)
		}
		_, deleteErr := osutil.RunCmd(2*time.Minute, "", "vmrun", "-T", "ws", "deleteVM", vmx)
		if _, statErr := os.Stat(vmx); !os.IsNotExist(statErr) {
			cleanupErr := fmt.Errorf("failed to delete stale VMware clone %v: vmrun error %v, VMX still present: %v",
				vmx, deleteErr, statErr)
			log.Logf(0, "%v", cleanupErr)
			return cleanupErr
		}
	}
	if pool.env != nil && pool.env.Workdir != "" {
		if err := pruneInventory(pool.env.Workdir); err != nil {
			return err
		}
	}
	return nil
}

func (pool *Pool) Create(workdir string, index int) (vmimpl.Instance, error) {
	createStarted := time.Now()
	if pool.cfg.ReuseAfterCrash {
		pool.reuseMu.Lock()
		reused := pool.reusable[index]
		delete(pool.reusable, index)
		pool.reuseMu.Unlock()
		if reused != nil {
			reused.closed = make(chan bool)
			reused.forwardPort = 0
			reused.reuseReady = false
			reused.bugcheckBase = snapshotVMwareLog(reused.vmx)
			reused.bugcheckLog = nil
			if err := reused.prepareCrashDumpWithRetry(10*time.Second, 2*time.Second); err == nil {
				os.RemoveAll(workdir)
				log.Logf(1, "VM-%d: rebooted clone ready after %v", index+1,
					time.Since(createStarted).Round(100*time.Millisecond))
				return reused, nil
			} else {
				log.Logf(0, "VM-%d: rebooted clone unavailable; creating a clean clone: %v", index+1, err)
				reused.Close()
				if reused.deleted {
					os.RemoveAll(filepath.Dir(filepath.Dir(reused.vmx)))
				}
			}
		}
	}
	createTime := strconv.FormatInt(time.Now().UnixNano(), 10)
	vmx := filepath.Join(workdir, createTime, "syzkaller.vmx")
	sshkey := pool.env.SSHKey
	sshuser := pool.env.SSHUser
	inst := &instance{
		index:        index,
		pool:         pool,
		cfg:          pool.cfg,
		debug:        pool.env.Debug,
		baseVMX:      pool.cfg.BaseVMX,
		vmx:          vmx,
		workdir:      pool.env.Workdir,
		sshkey:       sshkey,
		sshuser:      sshuser,
		closed:       make(chan bool),
		setupContext: pool.setupContext,
	}
	if err := inst.clone(); err != nil {
		// vmrun can leave a partly created VM behind when cloning fails.
		inst.cleanupFailedCreate()
		return nil, err
	}
	inst.bugcheckBase = snapshotVMwareLog(inst.vmx)
	inst.bugcheckLog = nil
	cloneDone := time.Now()
	if err := inst.boot(); err != nil {
		inst.cleanupFailedCreate()
		return nil, err
	}
	bootDone := time.Now()
	if inst.cfg.CollectCrashDump {
		if err := inst.prepareCrashDump(); err != nil {
			inst.cleanupFailedCreate()
			return nil, fmt.Errorf("failed to prepare crash dumps: %w", err)
		}
	}
	log.Logf(1, "VM-%d: clone ready after %v (clone %v, boot/IP %v, SSH/dump setup %v)",
		index+1, time.Since(createStarted).Round(100*time.Millisecond), cloneDone.Sub(createStarted).Round(100*time.Millisecond),
		bootDone.Sub(cloneDone).Round(100*time.Millisecond), time.Since(bootDone).Round(100*time.Millisecond))
	return inst, nil
}

func (inst *instance) cleanupFailedCreate() {
	if _, err := os.Stat(inst.vmx); err == nil {
		inst.Close()
	}
}

func (inst *instance) clone() error {
	if inst.debug {
		log.Logf(0, "cloning %v to %v", inst.baseVMX, inst.vmx)
	}
	// if _, err := osutil.RunCmd(5*time.Minute, "", "vmrun", "clone", inst.baseVMX, inst.vmx, "full"); err != nil {
	// 	return err
	// }
	if output, err := inst.runSetupCmd(5*time.Minute, "vmrun", "-T", "ws", "clone", inst.baseVMX, inst.vmx,
		"linked", "-snapshot="+inst.cfg.Snapshot); err != nil {
		if strings.Contains(string(output), "should not be powered on") {
			return fmt.Errorf("VMware cannot clone a running source VM or a snapshot of a running VM; power off the source and use a powered-off snapshot %q: %w", inst.cfg.Snapshot, err)
		}
		return err
	}
	// Linked clones inherit the serial pipe from the base VM. Give every
	// instance a private pipe so parallel clones cannot collide.
	data, err := os.ReadFile(inst.vmx)
	if err != nil {
		return err
	}
	oldPipe := []byte(`serial0.fileName = "/tmp/windows"`)
	newPipe := []byte(fmt.Sprintf(`serial0.fileName = "%s"`,
		filepath.Join(filepath.Dir(inst.vmx), "windows.serial")))
	if bytes.Contains(data, oldPipe) {
		data = bytes.ReplaceAll(data, oldPipe, newPipe)
		if err := os.WriteFile(inst.vmx, data, 0600); err != nil {
			return err
		}
	}
	return nil
}

func (inst *instance) boot() error {
	if inst.debug {
		log.Logf(0, "starting %v", inst.vmx)
	}
	output, startErr := inst.runSetupCmd(5*time.Minute, "vmrun", "-T", "ws", "start", inst.vmx)
	if inst.setupContext != nil && inst.setupContext.Err() != nil {
		return inst.setupContext.Err()
	}
	if startErr != nil && !strings.Contains(string(output), "Cannot connect to the virtual machine") {
		return startErr
	}
	if evidence := inst.vmwareBugcheckEvidence(); len(evidence) != 0 {
		return fmt.Errorf("Windows bugcheck while booting clone: %s", strings.TrimSpace(string(evidence)))
	}
	if startErr != nil {
		log.Logf(0, "VMware reported a connection error while starting a clone; checking whether the guest booted")
	}
	if inst.debug {
		log.Logf(0, "getting IP of %v", inst.vmx)
	}
	if startErr == nil {
		ip, err := inst.waitGuestIPWithBugcheck(5 * time.Minute)
		if err != nil {
			return err
		}
		inst.ipAddr = strings.TrimSpace(string(ip))
	} else {
		deadline := time.Now().Add(2 * time.Minute)
		var lastErr error
		for time.Now().Before(deadline) {
			if inst.setupContext != nil && inst.setupContext.Err() != nil {
				return inst.setupContext.Err()
			}
			wait := time.Until(deadline)
			if wait > time.Minute {
				wait = time.Minute
			}
			ip, err := inst.waitGuestIPWithBugcheck(wait)
			if evidence := inst.vmwareBugcheckEvidence(); len(evidence) != 0 {
				return fmt.Errorf("Windows bugcheck while booting clone: %s", strings.TrimSpace(string(evidence)))
			}
			if err == nil && strings.TrimSpace(string(ip)) != "" {
				inst.ipAddr = strings.TrimSpace(string(ip))
				break
			}
			if err == nil {
				err = fmt.Errorf("VMware returned an empty guest IP address")
			}
			lastErr = err
			time.Sleep(3 * time.Second)
		}
		if inst.ipAddr == "" {
			return fmt.Errorf("VMware start reported %v and guest IP lookup failed: %v", startErr, lastErr)
		}
	}
	if inst.ipAddr == "" {
		return fmt.Errorf("VMware returned no guest IP address for %v", inst.vmx)
	}
	if inst.debug {
		log.Logf(0, "VM %v has IP: %v", inst.vmx, inst.ipAddr)
	}
	return nil
}

func (inst *instance) waitGuestIPWithBugcheck(timeout time.Duration) ([]byte, error) {
	parent := inst.setupContext
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	type result struct {
		output []byte
		err    error
	}
	done := make(chan result, 1)
	go func() {
		output, err := osutil.Run(timeout, exec.CommandContext(ctx,
			"vmrun", "-T", "ws", "getGuestIPAddress", inst.vmx, "-wait"))
		done <- result{output, err}
	}()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case res := <-done:
			if evidence := inst.vmwareBugcheckEvidence(); len(evidence) != 0 {
				return nil, fmt.Errorf("Windows bugcheck while booting clone: %s", strings.TrimSpace(string(evidence)))
			}
			return res.output, res.err
		case <-ticker.C:
			if evidence := inst.vmwareBugcheckEvidence(); len(evidence) != 0 {
				return nil, fmt.Errorf("Windows bugcheck while booting clone: %s", strings.TrimSpace(string(evidence)))
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (inst *instance) Forward(port int) (string, error) {
	if inst.forwardPort != 0 {
		return "", fmt.Errorf("isolated: Forward port already set")
	}
	if port == 0 {
		return "", fmt.Errorf("isolated: Forward port is zero")
	}
	inst.forwardPort = port
	return fmt.Sprintf("127.0.0.1:%v", port), nil
}

func (inst *instance) Close() {
	_, vmxErr := os.Stat(inst.vmx)
	if inst.reuseReady && inst.pool != nil && vmxErr == nil &&
		(inst.setupContext == nil || inst.setupContext.Err() == nil) {
		inst.reuseReady = false
		inst.pool.reuseMu.Lock()
		if inst.pool.reusable == nil {
			inst.pool.reusable = make(map[int]*instance)
		}
		inst.pool.reusable[inst.index] = inst
		inst.pool.reuseMu.Unlock()
		close(inst.closed)
		return
	}
	if _, err := os.Stat(inst.vmx); os.IsNotExist(err) {
		inst.deleted = true
		if inst.workdir != "" {
			if err := pruneInventory(inst.workdir); err != nil {
				log.Logf(0, "failed to clean VMware inventory: %v", err)
			}
		}
		close(inst.closed)
		return
	}
	if inst.debug {
		log.Logf(0, "stopping %v", inst.vmx)
	}
	if output, err := osutil.RunCmd(2*time.Minute, "", "vmrun", "-T", "ws", "stop", inst.vmx, "hard"); err != nil && !strings.Contains(string(output), "not powered on") {
		log.Logf(0, "failed to stop VMware clone %v: %v", inst.vmx, err)
	}
	if inst.debug {
		log.Logf(0, "deleting %v", inst.vmx)
	}
	if _, err := osutil.RunCmd(2*time.Minute, "", "vmrun", "-T", "ws", "deleteVM", inst.vmx); err != nil {
		if _, statErr := os.Stat(inst.vmx); !os.IsNotExist(statErr) {
			log.Logf(0, "failed to delete VMware clone %v: %v", inst.vmx, err)
		}
	}
	if _, err := os.Stat(inst.vmx); os.IsNotExist(err) {
		inst.deleted = true
	}
	if inst.deleted && inst.workdir != "" {
		if err := pruneInventory(inst.workdir); err != nil {
			log.Logf(0, "failed to clean VMware inventory: %v", err)
		}
	}
	close(inst.closed)
}

func (inst *instance) DiscardReuse() {
	inst.reuseReady = false
}

func (inst *instance) CleanupSucceeded() bool {
	return inst.deleted
}

func (inst *instance) InstanceWorkdir() string {
	return filepath.Dir(filepath.Dir(inst.vmx))
}

func (inst *instance) Copy(hostSrc string) (string, error) {
	base := filepath.Base(hostSrc)
	//vmDst := filepath.Join("/", base)
	vmDst := base

	args := append(vmimpl.SCPArgs(inst.debug, inst.sshkey, 22),
		hostSrc, fmt.Sprintf("%v@%v:%v", inst.sshuser, inst.ipAddr, vmDst))

	if inst.debug {
		log.Logf(0, "running command: scp %#v", args)
	}

	_, err := inst.runSetupCmd(3*time.Minute, "scp", args...)
	if err != nil {
		return "", err
	}
	// Go refuses to execute a program found implicitly in the current
	// directory. Windows accepts an explicit .\ prefix.
	return ".\\" + vmDst, nil
}

func waitForConsoleConnect(merger *vmimpl.OutputMerger) error {
	// We've started the console reading ssh command, but it has not necessary connected yet.
	// If we proceed to running the target command right away, we can miss part
	// of console output. During repro we can crash machines very quickly and
	// would miss beginning of a crash. Before ssh starts piping console output,
	// it usually prints:
	// "serialport: Connected to ... port 1 (session ID: ..., active connections: 1)"
	// So we wait for this line, or at least a minute and at least some output.
	timeout := time.NewTimer(time.Minute)
	defer timeout.Stop()
	connectedMsg := []byte("serialport: Connected")
	permissionDeniedMsg := []byte("Permission denied (publickey)")
	var output []byte
	for {
		select {
		case out := <-merger.Output:
			output = append(output, out...)
			if bytes.Contains(output, connectedMsg) {
				// Just to make sure (otherwise we still see trimmed reports).
				time.Sleep(5 * time.Second)
				return nil
			}
			if bytes.Contains(output, permissionDeniedMsg) {
				return fmt.Errorf("broken console: %s", permissionDeniedMsg)
			}
		case <-timeout.C:
			if len(output) == 0 {
				return fmt.Errorf("broken console: no output")
			}
			return nil
		}
	}
}

func (inst *instance) Run(timeout time.Duration, stop <-chan bool, command string) (
	<-chan []byte, <-chan error, error) {
	if evidence := inst.vmwareBugcheckEvidence(); len(evidence) != 0 {
		return nil, nil, fmt.Errorf("Windows bugcheck before starting guest command: %s",
			strings.TrimSpace(string(evidence)))
	}
	/* vmxDir := filepath.Dir(inst.vmx)

	serial := filepath.Join(vmxDir, "serial")
	dmesg, err := net.Dial("unix", serial)
	if err != nil {
		return nil, nil, err
	} */

	rpipe, wpipe, err := osutil.LongPipe()
	if err != nil {
		//dmesg.Close()
		return nil, nil, err
	}

	args := vmimpl.SSHArgs(inst.debug, inst.sshkey, 22)
	// Detect a bugcheck even when the TCP connection remains half-open.
	args = append(args,
		"-o", "ServerAliveInterval=2",
		"-o", "ServerAliveCountMax=3",
		"-o", "TCPKeepAlive=yes")
	// Forward target port as part of the ssh connection (reverse proxy)
	if inst.forwardPort != 0 {
		proxy := fmt.Sprintf("%v:127.0.0.1:%v", inst.forwardPort, inst.forwardPort)
		args = append(args, "-R", proxy)
	}
	//args = append(args, inst.sshuser+"@"+inst.ipAddr, "cd / && exec "+command)
	args = append(args, inst.sshuser+"@"+inst.ipAddr, command)
	if inst.debug {
		log.Logf(0, "running command: ssh %#v", args)
	}
	cmd := osutil.Command("ssh", args...)
	cmd.Stdout = wpipe
	cmd.Stderr = wpipe
	inst.bugcheckBase = snapshotVMwareLog(inst.vmx)
	inst.bugcheckLog = nil
	if err := cmd.Start(); err != nil {
		//dmesg.Close()
		rpipe.Close()
		wpipe.Close()
		return nil, nil, err
	}
	wpipe.Close()

	var tee io.Writer
	if inst.debug {
		tee = os.Stdout
	}
	merger := vmimpl.NewOutputMerger(tee)
	//merger.Add("dmesg", dmesg)
	merger.Add("ssh", rpipe)

	outc, errc, err := vmimpl.Multiplex(cmd, merger, nil, timeout, stop, inst.closed, inst.debug)
	if err != nil {
		return nil, nil, err
	}
	return outc, inst.watchBugchecks(errc, time.Second), nil
}

func (inst *instance) Diagnose(rep *report.Report) ([]byte, bool) {
	return nil, false
}
