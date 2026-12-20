// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vmware

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

var inventoryMu sync.Mutex
var inventoryKey = regexp.MustCompile(`^(vmlist|index)([0-9]+)\.`)

// pruneInventory removes only missing syzkaller clones from Workstation's
// library. vmrun deleteVM removes the files but leaves their library entries.
func pruneInventory(workdir string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	return pruneInventoryFile(filepath.Join(home, ".vmware", "inventory.vmls"), workdir)
}

func pruneInventoryFile(path, workdir string) error {
	inventoryMu.Lock()
	defer inventoryMu.Unlock()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	lines := strings.Split(string(data), "\n")
	remove := make(map[string]bool)
	for _, line := range lines {
		parts := strings.SplitN(line, " = ", 2)
		if len(parts) != 2 || (!strings.HasSuffix(parts[0], ".config") && !strings.HasSuffix(parts[0], ".id")) {
			continue
		}
		match := inventoryKey.FindStringSubmatch(parts[0])
		if match == nil {
			continue
		}
		vmx, err := strconv.Unquote(parts[1])
		if err != nil || filepath.Base(vmx) != "syzkaller.vmx" {
			continue
		}
		rel, err := filepath.Rel(workdir, vmx)
		if err != nil || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || rel == ".." ||
			!strings.HasPrefix(rel, "instance-") {
			continue
		}
		if _, err := os.Stat(vmx); os.IsNotExist(err) {
			remove[match[1]+match[2]] = true
		}
	}
	if len(remove) == 0 {
		return nil
	}
	var output bytes.Buffer
	indexIDs := make(map[string]string)
	nextIndex := 0
	for _, line := range lines {
		if line == "" {
			continue
		}
		match := inventoryKey.FindStringSubmatch(line)
		if match != nil {
			key := match[1] + match[2]
			if remove[key] {
				continue
			}
			if match[1] == "index" {
				newID, ok := indexIDs[key]
				if !ok {
					newID = strconv.Itoa(nextIndex)
					indexIDs[key] = newID
					nextIndex++
				}
				line = "index" + newID + strings.TrimPrefix(line, "index"+match[2])
			}
		} else if strings.HasPrefix(line, "index.count = ") {
			line = fmt.Sprintf("index.count = %q", strconv.Itoa(nextIndex))
		}
		output.WriteString(line)
		output.WriteByte('\n')
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".inventory-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(output.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
