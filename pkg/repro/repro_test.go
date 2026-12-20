// Copyright 2017 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package repro

import (
	"math/rand"
	"os"
	"testing"
	"time"

	"github.com/google/syzkaller/pkg/csource"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/sys/targets"
)

func initTest(t *testing.T) (*rand.Rand, int) {
	iters := 1000
	if testing.Short() {
		iters = 100
	}
	seed := time.Now().UnixNano()
	if os.Getenv("CI") != "" {
		seed = 0 // required for deterministic coverage reports
	}
	rs := rand.NewSource(seed)
	t.Logf("seed=%v", seed)
	return rand.New(rs), iters
}

func TestLastScreenedProgram(t *testing.T) {
	target, err := prog.GetTarget("windows", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	output := []byte("12:00:00 executing program 0:\nGetCurrentProcess()\n" +
		"12:00:01 executing program 0:\nGetCurrentThread()\n")
	program := lastScreenedProgram(target, output)
	if program == nil || len(program.Calls) != 1 || program.Calls[0].Meta.Name != "GetCurrentThread" {
		t.Fatalf("last announced program: %v", program)
	}
}

func TestWindowsIOCTLPairs(t *testing.T) {
	target, err := prog.GetTarget("windows", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	program, err := target.Deserialize([]byte(`r0 = CreateFile2(0x0, 0x0, 0x0, 0x3, 0x0)
r1 = CreateFile2(0x0, 0x0, 0x0, 0x3, 0x0)
DeviceIoControl(r0, 0x222003, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0)
DeviceIoControl(r1, 0x222003, 0x0, 0x320, 0x0, 0x0, 0x0, 0x0)
`), prog.NonStrict)
	if err != nil {
		t.Fatal(err)
	}
	pairs := windowsIOCTLPairs([]*prog.LogEntry{{P: program}})
	if len(pairs) != 2 {
		t.Fatalf("got %d IOCTL pairs, want 2", len(pairs))
	}
	for i, pair := range pairs {
		if len(pair.P.Calls) != 2 || pair.P.Calls[0].Meta.Name != "CreateFile2" ||
			pair.P.Calls[1].Meta.Name != "DeviceIoControl" {
			t.Fatalf("pair %d has unexpected calls: %s", i, pair.P.Serialize())
		}
		handle, ok := pair.P.Calls[1].Args[0].(*prog.ResultArg)
		if !ok || handle.Res != pair.P.Calls[0].Ret {
			t.Fatalf("pair %d lost its file handle dependency", i)
		}
	}
}

func TestBisect(t *testing.T) {
	ctx := &context{
		stats: new(Stats),
	}

	rd, iters := initTest(t)
	for n := 0; n < iters; n++ {
		var progs []*prog.LogEntry
		numTotal := rd.Intn(300)
		numGuilty := 0
		for i := 0; i < numTotal; i++ {
			var prog prog.LogEntry
			if rd.Intn(30) == 0 {
				prog.Proc = 42
				numGuilty++
			}
			progs = append(progs, &prog)
		}
		if numGuilty == 0 {
			var prog prog.LogEntry
			prog.Proc = 42
			progs = append(progs, &prog)
			numGuilty++
		}
		progs, _ = ctx.bisectProgs(progs, func(p []*prog.LogEntry) (bool, error) {
			guilty := 0
			for _, prog := range p {
				if prog.Proc == 42 {
					guilty++
				}
			}
			return guilty == numGuilty, nil
		})
		if numGuilty > 8 && len(progs) == 0 {
			// Bisection has been aborted.
			continue
		}
		if len(progs) != numGuilty {
			t.Fatalf("bisect test failed: wrong number of guilty progs: got: %v, want: %v", len(progs), numGuilty)
		}
		for _, prog := range progs {
			if prog.Proc != 42 {
				t.Fatalf("bisect test failed: wrong program is guilty: progs: %v", progs)
			}
		}
	}
}

func TestSimplifies(t *testing.T) {
	opts := csource.Options{
		Threaded:     true,
		Repeat:       true,
		Procs:        10,
		Sandbox:      "namespace",
		NetInjection: true,
		NetDevices:   true,
		NetReset:     true,
		Cgroups:      true,
		UseTmpDir:    true,
		HandleSegv:   true,
		Repro:        true,
	}
	var check func(opts csource.Options, i int)
	check = func(opts csource.Options, i int) {
		if err := opts.Check(targets.Linux); err != nil {
			t.Fatalf("opts are invalid: %v", err)
		}
		if i == len(cSimplifies) {
			return
		}
		check(opts, i+1)
		if cSimplifies[i](&opts) {
			check(opts, i+1)
		}
	}
	check(opts, 0)
}
