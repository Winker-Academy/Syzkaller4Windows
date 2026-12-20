// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vmware

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/vm/vmimpl"
)

const crashDumpWait = 90 * time.Second
const crashDumpPrepareWait = 90 * time.Second

// Windows OpenSSH starts a shell. EncodedCommand keeps PowerShell quoting
// independent of that shell and of spaces in the debugger path.
func encodePowerShell(script string) string {
	runes := utf16.Encode([]rune(script))
	data := make([]byte, len(runes)*2)
	for i, r := range runes {
		binary.LittleEndian.PutUint16(data[i*2:], r)
	}
	return base64.StdEncoding.EncodeToString(data)
}

func psQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func (inst *instance) runPowerShell(timeout time.Duration, script string) ([]byte, error) {
	args := vmimpl.SSHArgs(false, inst.sshkey, 22)
	args = append(args, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
		inst.sshuser+"@"+inst.ipAddr,
		"powershell.exe -NoProfile -NonInteractive -EncodedCommand "+encodePowerShell(script))
	return inst.runSetupCmd(timeout, "ssh", args...)
}

// The source snapshot must not contribute an old dump to a new crash report.
func (inst *instance) prepareCrashDump() error {
	return inst.prepareCrashDumpWithRetry(crashDumpPrepareWait, 3*time.Second)
}

func (inst *instance) prepareCrashDumpWithRetry(maxWait, retryDelay time.Duration) error {
	const script = `
$dir = Join-Path $env:SystemRoot 'Minidump'
if (Test-Path $dir) { Get-ChildItem $dir -Filter '*.dmp' | Remove-Item -Force -ErrorAction Stop }
$memoryDump = Join-Path $env:SystemRoot 'MEMORY.DMP'
if (Test-Path $memoryDump) { Remove-Item $memoryDump -Force -ErrorAction Stop }
`
	deadline := time.Now().Add(maxWait)
	for {
		if inst.setupContext != nil && inst.setupContext.Err() != nil {
			return inst.setupContext.Err()
		}
		if evidence := inst.vmwareBugcheckEvidence(); len(evidence) != 0 {
			return fmt.Errorf("Windows bugcheck while preparing clone: %s", strings.TrimSpace(string(evidence)))
		}
		output, err := inst.runPowerShell(30*time.Second, script)
		if err == nil {
			return nil
		}
		if evidence := inst.vmwareBugcheckEvidence(); len(evidence) != 0 {
			return fmt.Errorf("Windows bugcheck while preparing clone: %s", strings.TrimSpace(string(evidence)))
		}
		if inst.setupContext != nil && inst.setupContext.Err() != nil {
			return inst.setupContext.Err()
		}
		// VMware can report the guest IP before Windows starts OpenSSH.
		// Retry transport failures, but surface authentication and PowerShell
		// errors immediately instead of waiting for the whole boot deadline.
		if !temporarySSHFailure(output) || time.Now().Add(retryDelay).After(deadline) {
			return err
		}
		if inst.setupContext != nil {
			select {
			case <-inst.setupContext.Done():
				return inst.setupContext.Err()
			case <-time.After(retryDelay):
			}
		} else {
			time.Sleep(retryDelay)
		}
	}
}

func temporarySSHFailure(output []byte) bool {
	message := strings.ToLower(string(output))
	return strings.Contains(message, "connection refused") ||
		strings.Contains(message, "connection timed out") ||
		strings.Contains(message, "connection reset") ||
		strings.Contains(message, "no route to host")
}

func (inst *instance) CollectCrash() ([]byte, []byte, error) {
	if !inst.cfg.CollectCrashDump {
		return nil, inst.vmwareBugcheckEvidence(), nil
	}
	wait := crashDumpWait
	if inst.cfg.CrashDumpWaitSec > 0 {
		wait = time.Duration(inst.cfg.CrashDumpWaitSec) * time.Second
	}
	deadline := time.Now().Add(wait)
	var lastErr error
	for time.Now().Before(deadline) {
		if inst.setupContext != nil && inst.setupContext.Err() != nil {
			return nil, inst.vmwareBugcheckEvidence(), inst.setupContext.Err()
		}
		// A powered-off clone can be started again after Windows wrote its dump.
		ip, err := inst.runSetupCmd(12*time.Second, "vmrun", "-T", "ws", "getGuestIPAddress", inst.vmx)
		if err != nil {
			if strings.Contains(string(ip), "not powered on") {
				_, _ = inst.runSetupCmd(30*time.Second, "vmrun", "-T", "ws", "start", inst.vmx, "nogui")
			}
			lastErr = err
		} else if addr := strings.TrimSpace(string(ip)); addr != "" {
			inst.ipAddr = addr
			dump, dumpErr := inst.readCrashDump()
			if dumpErr == nil {
				analysis := inst.vmwareBugcheckEvidence()
				if inst.cfg.AnalyzeCrashDump == nil || *inst.cfg.AnalyzeCrashDump {
					log.Logf(1, "VM-%d: Windows dump collected; debugger analysis running", inst.index+1)
					analysis = append(analysis, inst.analyzeCrashDump()...)
				} else {
					log.Logf(1, "VM-%d: Windows dump collected; KD analysis deferred", inst.index+1)
					analysis = append(analysis, []byte("Detailed KD analysis deferred until after the campaign.\n")...)
				}
				inst.reuseReady = inst.cfg.ReuseAfterCrash
				return dump, analysis, nil
			}
			analysis := inst.vmwareBugcheckEvidence()
			if hasWindowsDump(dumpErr) {
				if inst.cfg.AnalyzeCrashDump == nil || *inst.cfg.AnalyzeCrashDump {
					analysis = append(analysis, inst.analyzeCrashDump()...)
				} else {
					analysis = append(analysis, []byte("KD analysis deferred until after the campaign.\n")...)
				}
				return nil, analysis, nil
			}
			lastErr = dumpErr
		}
		time.Sleep(5 * time.Second)
	}
	return nil, append(inst.vmwareBugcheckEvidence(), []byte("Windows crash dump unavailable.\n")...),
		fmt.Errorf("no dump collected after %v: %v", wait, lastErr)
}

func (inst *instance) vmwareBugcheckEvidence() []byte {
	data := vmwareLogSince(inst.vmx, inst.bugcheckBase)
	if len(data) < len(inst.bugcheckLog) {
		data = inst.bugcheckLog
	}
	var code, instruction string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "WinBSOD: Synthetic MSR[0x40000100]") {
			code = vmwareHexValue(line)
			instruction = ""
		} else if code != "" && strings.Contains(line, "WinBSOD: Synthetic MSR[0x40000103]") {
			instruction = vmwareHexValue(line)
		}
	}
	if code == "" {
		return nil
	}
	analysis := "BUGCHECK_CODE: " + code + "\n"
	if instruction != "" {
		analysis += "BUGCHECK_P3: " + instruction + "\n"
	}
	return []byte(analysis)
}

func (inst *instance) CrashBugcheckEvidence() []byte {
	return inst.vmwareBugcheckEvidence()
}

func vmwareHexValue(line string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	value := strings.ToLower(fields[len(fields)-1])
	if !strings.HasPrefix(value, "0x") {
		return ""
	}
	if _, err := strconv.ParseUint(strings.TrimPrefix(value, "0x"), 16, 64); err != nil {
		return ""
	}
	return value
}

func (inst *instance) readCrashDump() ([]byte, error) {
	output, err := inst.runPowerShell(20*time.Second, `
$d = Get-ChildItem (Join-Path $env:SystemRoot 'Minidump') -Filter '*.dmp' -ErrorAction SilentlyContinue |
  Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
if ($null -eq $d) {
  $p = Join-Path $env:SystemRoot 'MEMORY.DMP'
  if (Test-Path $p) { $d = Get-Item $p }
}
if ($null -eq $d) { exit 3 }
if ($d.Length -gt 16777216) { Write-Output ('SYZ_DUMP_TOO_LARGE=' + $d.FullName); exit 0 }
Write-Output ('SYZ_DUMP=' + [Convert]::ToBase64String([IO.File]::ReadAllBytes($d.FullName)))
`)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(output), "\n") {
		if strings.HasPrefix(line, "SYZ_DUMP=") {
			return base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(line, "SYZ_DUMP=")))
		}
		if strings.HasPrefix(line, "SYZ_DUMP_TOO_LARGE=") {
			return nil, fmt.Errorf("Windows crash dump exists at %s but exceeds the 16 MiB transfer limit", strings.TrimSpace(strings.TrimPrefix(line, "SYZ_DUMP_TOO_LARGE=")))
		}
	}
	return nil, fmt.Errorf("guest returned no dump data")
}

func (inst *instance) analyzeCrashDump() []byte {
	if inst.cfg.KDPath == "" {
		return []byte("Dump saved; configure vm.kd_path to analyze it.\n")
	}
	symbolPath := inst.cfg.SymbolPath
	if symbolPath == "" {
		symbolPath = `srv*C:\Symbols*https://msdl.microsoft.com/download/symbols`
	}
	script := fmt.Sprintf(`
$d = Get-ChildItem (Join-Path $env:SystemRoot 'Minidump') -Filter '*.dmp' |
  Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
if ($null -eq $d) {
  $p = Join-Path $env:SystemRoot 'MEMORY.DMP'
  if (Test-Path $p) { $d = Get-Item $p }
}
if ($null -eq $d) { Write-Output 'SYZ_ANALYSIS=no Windows dump found in Minidump or MEMORY.DMP'; exit 0 }
$kd = %s
if (!(Test-Path $kd)) { Write-Output 'SYZ_ANALYSIS=kd.exe not found'; exit 0 }
$text = (& $kd -z $d.FullName -y %s -c '!analyze -v; .bugcheck; q' 2>&1 | Out-String)
if ($text -match 'TRAP_FRAME:\s+([0-9a-fA-F\x60]+)') {
  $text += (& $kd -z $d.FullName -y %s -c ('.trap ' + $Matches[1] + '; r; kv; u @rip L8; q') 2>&1 | Out-String)
} elseif ($text -match 'CONTEXT:\s+([0-9a-fA-F\x60]+)') {
  $text += (& $kd -z $d.FullName -y %s -c ('.cxr ' + $Matches[1] + '; r; kv; u @rip L8; q') 2>&1 | Out-String)
}
Write-Output ('SYZ_ANALYSIS=' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
`, psQuote(inst.cfg.KDPath), psQuote(symbolPath), psQuote(symbolPath), psQuote(symbolPath))
	output, err := inst.runPowerShell(2*time.Minute, script)
	if err != nil {
		if inst.setupContext != nil && inst.setupContext.Err() != nil {
			return []byte("KD analysis interrupted during shutdown; the crash report was saved.\n")
		}
		return []byte("kd.exe analysis failed: " + briefSSHError(err) + "\n")
	}
	for _, line := range strings.Split(string(output), "\n") {
		if !strings.HasPrefix(line, "SYZ_ANALYSIS=") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, "SYZ_ANALYSIS="))
		decoded, err := base64.StdEncoding.DecodeString(value)
		if err == nil {
			return decoded
		}
		return []byte(value + "\n")
	}
	return []byte("kd.exe returned no analysis.\n")
}

func hasWindowsDump(err error) bool {
	return err != nil && strings.Contains(err.Error(), "Windows crash dump exists at ")
}

func briefSSHError(err error) string {
	message := err.Error()
	if i := strings.Index(message, "ssh: "); i >= 0 {
		return strings.TrimSpace(strings.SplitN(message[i:], "\n", 2)[0])
	}
	if strings.Contains(message, "signal: killed") {
		return "SSH command timed out"
	}
	if strings.Contains(message, "context canceled") {
		return "SSH command canceled"
	}
	if i := strings.Index(message, "exit status "); i >= 0 {
		return strings.TrimSpace(strings.SplitN(message[i:], "\n", 2)[0])
	}
	return "SSH command failed"
}
