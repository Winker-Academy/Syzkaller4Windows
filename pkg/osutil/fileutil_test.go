// Copyright 2015 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package osutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func TestProcessTempDirWithCleanup(t *testing.T) {
	workdir := t.TempDir()
	stale := filepath.Join(workdir, "instance-0")
	if err := os.Mkdir(stale, 0700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(filepath.Join(stale, ".pid"), []byte("999999999")); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(stale, "old-vm")
	if err := WriteFile(marker, []byte("old")); err != nil {
		t.Fatal(err)
	}
	called := 0
	path, err := ProcessTempDirWithCleanup(workdir, func(path string) error {
		called++
		if path != stale {
			t.Fatalf("cleanup path: got %q, want %q", path, stale)
		}
		return errors.New("cleanup failed")
	})
	if err != nil || path == stale || called != 1 {
		t.Fatalf("failed cleanup: path=%q, err=%v, called=%v", path, err, called)
	}
	if _, err := os.Stat(stale); err != nil {
		t.Fatalf("stale directory was removed: %v", err)
	}
	path, err = ProcessTempDirWithCleanup(workdir, func(string) error {
		called++
		return nil
	})
	if err != nil || called != 2 || path != stale {
		t.Fatalf("successful cleanup: path=%q, err=%v, called=%v", path, err, called)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("stale VM was not removed: %v", err)
	}
}

func TestProcessTempDir(t *testing.T) {
	for try := 0; try < 10; try++ {
		func() {
			tmp := t.TempDir()
			const P = 16
			// Pre-create half of the instances with stale pid.
			var dirs []string
			for i := 0; i < P/2; i++ {
				dir, err := ProcessTempDir(tmp)
				if err != nil {
					t.Fatalf("failed to create process temp dir")
				}
				dirs = append(dirs, dir)
			}
			for _, dir := range dirs {
				if err := WriteFile(filepath.Join(dir, ".pid"), []byte(strconv.Itoa(999999999))); err != nil {
					t.Fatalf("failed to write pid file: %v", err)
				}
			}
			// Now request a bunch of instances concurrently.
			done := make(chan error)
			allDirs := make(map[string]bool)
			var mu sync.Mutex
			for p := 0; p < P; p++ {
				go func() {
					dir, err := ProcessTempDir(tmp)
					if err != nil {
						done <- fmt.Errorf("failed to create temp dir: %v", err)
						return
					}
					mu.Lock()
					present := allDirs[dir]
					allDirs[dir] = true
					mu.Unlock()
					if present {
						done <- fmt.Errorf("duplicate dir %v", dir)
						return
					}
					done <- nil
				}()
			}
			for p := 0; p < P; p++ {
				if err := <-done; err != nil {
					t.Error(err)
				}
			}
		}()
	}
}
