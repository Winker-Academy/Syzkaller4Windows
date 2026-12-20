// Copyright 2022 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package host

import "github.com/google/syzkaller/prog"

// This Windows fork also runs syz-manager on Linux VMware hosts. Syscall
// support is checked in the Windows guest, so there is no Linux-side probe.
func isSupported(c *prog.Syscall, target *prog.Target, sandbox string) (bool, string) {
	return true, ""
}
