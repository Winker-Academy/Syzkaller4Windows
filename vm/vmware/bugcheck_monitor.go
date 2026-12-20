// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vmware

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const vmwareBugcheckMarker = "WinBSOD: Synthetic MSR[0x40000100]"

type vmwareLogSnapshot struct {
	info os.FileInfo
	size int64
}

func snapshotVMwareLog(vmx string) vmwareLogSnapshot {
	info, err := os.Stat(filepath.Join(filepath.Dir(vmx), "vmware.log"))
	if err != nil {
		return vmwareLogSnapshot{}
	}
	return vmwareLogSnapshot{info: info, size: info.Size()}
}

// The SSH session normally closes after a BSOD, but it can take longer than
// VMware's own bugcheck report. Feed that report to the normal VM monitor.
func (inst *instance) watchBugchecks(errc <-chan error, interval time.Duration) <-chan error {
	result := make(chan error, 1)
	closed := inst.closed
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case err := <-errc:
				if err == nil && inst.captureBugcheck() {
					err = fmt.Errorf("VMware reported a Windows bugcheck")
				} else if err != nil {
					inst.captureBugcheck()
				}
				result <- err
				return
			case <-ticker.C:
				if inst.captureBugcheck() {
					result <- fmt.Errorf("VMware reported a Windows bugcheck")
					return
				}
			case <-closed:
				return
			}
		}
	}()
	return result
}

func (inst *instance) captureBugcheck() bool {
	data := vmwareLogSince(inst.vmx, inst.bugcheckBase)
	if !bytes.Contains(data, []byte(vmwareBugcheckMarker)) {
		return false
	}
	inst.bugcheckLog = data
	return true
}

func hasVMwareBugcheckSince(vmx string, baseline vmwareLogSnapshot) bool {
	return bytes.Contains(vmwareLogSince(vmx, baseline), []byte(vmwareBugcheckMarker))
}

func vmwareLogSince(vmx string, baseline vmwareLogSnapshot) []byte {
	f, err := os.Open(filepath.Join(filepath.Dir(vmx), "vmware.log"))
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil
	}
	const tailSize = 256 << 10
	start := int64(0)
	if baseline.info != nil && os.SameFile(info, baseline.info) && info.Size() >= baseline.size {
		start = baseline.size
	}
	if info.Size()-start > tailSize {
		start = info.Size() - tailSize
	}
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, tailSize))
	if err != nil {
		return nil
	}
	return data
}
