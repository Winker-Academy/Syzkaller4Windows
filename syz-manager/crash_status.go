// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/report"
)

const lostVMConnection = "lost connection to test machine"

type crashStatus struct {
	handled   bool
	confirmed bool
	recorded  bool
	title     string
	summary   string
}

func (crash *Crash) effectiveTitle() string {
	if crash.status.title != "" {
		return crash.status.title
	}
	return crash.Title
}

func (mgr *Manager) beginWindowsCrashAnalysis(index int, rep *report.Report) bool {
	if mgr.cfg.TargetOS != "windows" || mgr.cfg.Type != "vmware" || rep.Title != lostVMConnection {
		return false
	}
	mgr.stats.crashes.inc()
	mgr.stats.crashPending.inc()
	return true
}

func (mgr *Manager) collectCrashEvidence(index int, rep *report.Report,
	collect func() ([]byte, []byte, error)) ([]byte, []byte, crashStatus) {
	pending := mgr.beginWindowsCrashAnalysis(index, rep)
	if pending {
		defer mgr.stats.crashPending.add(-1)
	}
	dump, analysis, err := collect()
	if err != nil {
		analysis = append(analysis, []byte("\nDump collection: "+briefDumpCollectionError(err)+"\n")...)
	}
	if pending {
		return dump, analysis, mgr.finishWindowsCrashAnalysis(index, rep, dump, analysis)
	}
	return dump, analysis, crashStatus{}
}

func briefDumpCollectionError(err error) string {
	message := err.Error()
	if strings.Contains(message, "exit status 3") {
		return "Windows Minidump directory contained no .dmp file before the collection deadline. Check Windows crash dump settings, automatic restart, and page file configuration."
	}
	if strings.Contains(message, "exit status 4") {
		return "Windows crash dump exceeded the 16 MiB collection limit. Configure small memory dump (minidump) output."
	}
	if strings.Contains(message, "failed to run [\"ssh\"") {
		if output := strings.Index(message, "ssh: "); output >= 0 {
			return strings.TrimSpace(message[output:])
		}
		return "SSH failed while collecting the Windows crash dump. Check SSH connectivity and guest reboot status."
	}
	return message
}

func (mgr *Manager) finishWindowsCrashAnalysis(index int, rep *report.Report,
	dump, analysis []byte) crashStatus {
	status := classifyWindowsDump(dump, analysis)
	if status.confirmed {
		typeTitle := status.title
		if rep.Suppressed {
			typeTitle = "suppressed report"
		}
		mgr.mu.Lock()
		if !mgr.crashTypes[typeTitle] {
			mgr.crashTypes[typeTitle] = true
			mgr.stats.crashTypes.inc()
		}
		mgr.mu.Unlock()
		log.Logf(1, "VM-%d: crash confirmed: %s", index+1, status.summary)
	} else {
		mgr.stats.connectionLosses.inc()
		log.Logf(1, "VM-%d: connection lost; no Windows bugcheck confirmed", index+1)
	}
	status.recorded = true
	return status
}

func classifyWindowsDump(dump, analysis []byte) crashStatus {
	status := crashStatus{handled: true, title: "VM connection lost (bugcheck not confirmed)"}
	code := kdHexField(analysis, "BUGCHECK_CODE")
	if len(dump) == 0 && code == "" {
		return status
	}
	status.confirmed = true
	if code == "" {
		status.title = "Windows bugcheck (dump saved)"
		status.summary = status.title
		return status
	}
	status.title = "Windows bugcheck " + code
	location := kdLocation(analysis)
	if location != "" {
		status.title += " at " + location
	} else if code == "0x50" {
		// VMware can report the faulting instruction before KD has symbolized it.
		// The offset within a page survives KASLR and avoids one bucket for all 0x50 crashes.
		if instruction := kdHexField(analysis, "BUGCHECK_P3"); instruction != "" {
			if addr, err := strconv.ParseUint(strings.TrimPrefix(instruction, "0x"), 16, 64); err == nil {
				status.title += fmt.Sprintf(" at page offset 0x%x", addr&0xfff)
			}
		}
	}
	status.summary = status.title
	if code == "0x50" {
		if instruction := kdHexField(analysis, "BUGCHECK_P3"); instruction != "" {
			status.summary += " (instruction " + instruction + ")"
		}
	}
	return status
}

func kdField(analysis []byte, name string) string {
	prefix := name + ":"
	for _, line := range strings.Split(string(analysis), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

func kdHexField(analysis []byte, name string) string {
	fields := strings.Fields(kdField(analysis, name))
	if len(fields) == 0 {
		return ""
	}
	value := strings.TrimPrefix(strings.ToLower(fields[0]), "0x")
	number, err := strconv.ParseUint(value, 16, 64)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("0x%x", number)
}

func kdLocation(analysis []byte) string {
	for _, name := range []string{"SYMBOL_NAME", "MODULE_NAME", "IMAGE_NAME"} {
		value := kdField(analysis, name)
		if value == "" {
			continue
		}
		value = strings.Fields(value)[0]
		if len(value) > 100 {
			continue
		}
		valid := true
		for _, c := range value {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
				(c >= '0' && c <= '9') || strings.ContainsRune("_.!+-", c)) {
				valid = false
				break
			}
		}
		if valid {
			return value
		}
	}
	return ""
}

func sameWindowsBugcheck(expected, observed []byte) bool {
	code := kdHexField(expected, "BUGCHECK_CODE")
	if code == "" || code != kdHexField(observed, "BUGCHECK_CODE") {
		return false
	}
	if code != "0x50" {
		return true
	}
	expectedIP := kdHexField(expected, "BUGCHECK_P3")
	observedIP := kdHexField(observed, "BUGCHECK_P3")
	if expectedIP == "" || observedIP == "" {
		return false
	}
	parse := func(value string) uint64 {
		addr, _ := strconv.ParseUint(strings.TrimPrefix(value, "0x"), 16, 64)
		return addr
	}
	return parse(expectedIP)&0xfff == parse(observedIP)&0xfff
}
