// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import "testing"

func TestDedicatedReproductionResourceSelection(t *testing.T) {
	pool := &ResourcePool{Freed: make(chan interface{}, 1)}
	pool.Put(0, 1, 2)
	repro := pool.TakeMatching(1, func(index int) bool { return index >= 2 })
	if len(repro) != 1 || repro[0] != 2 {
		t.Fatalf("reproduction clone: %v", repro)
	}
	if extra := pool.TakeMatching(1, func(index int) bool { return index >= 2 }); extra != nil {
		t.Fatalf("reserved clone was allocated twice: %v", extra)
	}
	fuzz := pool.TakeMatching(2, func(index int) bool { return index < 2 })
	if len(fuzz) != 2 || fuzz[0] != 1 || fuzz[1] != 0 {
		t.Fatalf("fuzzing clones: %v", fuzz)
	}
}
