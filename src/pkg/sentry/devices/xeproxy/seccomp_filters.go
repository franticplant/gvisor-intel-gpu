// Copyright 2026 The gvisor-intel-gpu Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package xeproxy

import (
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/seccomp"
)

// Filters returns the host syscalls that this package needs.
func Filters() seccomp.SyscallRules {
	var ioctls []seccomp.SyscallRule
	for _, cmd := range []uintptr{
		cmdRW[drmVersion](nrVersion),
		cmdW[drmGemClose](nrGemClose),
		cmdRW[xeDeviceQuery](nrXeDeviceQuery),
		cmdRW[xeGemCreate](nrXeGemCreate),
		cmdRW[xeGemMmapOffset](nrXeGemMmapOffset),
		cmdRW[xeVMCreate](nrXeVMCreate),
		cmdW[xeIDPad](nrXeVMDestroy),
		cmdW[xeVMBind](nrXeVMBind),
		cmdRW[xeExecQueueCreate](nrXeExecQueueCreate),
		cmdW[xeIDPad](nrXeExecQueueDestroy),
		cmdRW[xeProperty](nrXeExecQueueGetProp),
		cmdW[xeExec](nrXeExec),
		cmdRW[xeWaitUserFence](nrXeWaitUserFence),
	} {
		ioctls = append(ioctls, seccomp.PerArg{seccomp.NonNegativeFD{}, seccomp.EqualTo(cmd)})
	}
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_IOCTL: seccomp.Or(ioctls),
		unix.SYS_MREMAP: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(0), /* old_size */
			seccomp.AnyValue{},
			seccomp.EqualTo(linux.MREMAP_MAYMOVE | linux.MREMAP_FIXED),
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
		unix.SYS_MMAP: seccomp.Or{
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.EqualTo(linux.PROT_READ | linux.PROT_WRITE),
				seccomp.EqualTo(linux.MAP_SHARED),
				seccomp.NonNegativeFD{},
			},
			seccomp.PerArg{ // block
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.EqualTo(linux.PROT_NONE),
				seccomp.EqualTo(linux.MAP_PRIVATE | linux.MAP_ANONYMOUS | linux.MAP_FIXED),
			},
		},
		unix.SYS_MUNMAP: seccomp.MatchAll{},
	})
}
