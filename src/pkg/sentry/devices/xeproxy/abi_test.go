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
	"testing"
	"unsafe"
)

// Command numbers as computed by a C compiler from the kernel's headers
// (Linux 7.0 include/uapi/drm/{drm,xe_drm}.h). They encode the struct sizes.
func TestCommands(t *testing.T) {
	for _, c := range []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"VERSION", cmdRW[drmVersion](nrVersion), DRM_IOCTL_VERSION},
		{"GEM_CLOSE", cmdW[drmGemClose](nrGemClose), DRM_IOCTL_GEM_CLOSE},
		{"DEVICE_QUERY", cmdRW[xeDeviceQuery](nrXeDeviceQuery), DRM_IOCTL_XE_DEVICE_QUERY},
		{"GEM_CREATE", cmdRW[xeGemCreate](nrXeGemCreate), DRM_IOCTL_XE_GEM_CREATE},
		{"GEM_MMAP_OFFSET", cmdRW[xeGemMmapOffset](nrXeGemMmapOffset), DRM_IOCTL_XE_GEM_MMAP_OFFSET},
		{"VM_CREATE", cmdRW[xeVMCreate](nrXeVMCreate), DRM_IOCTL_XE_VM_CREATE},
		{"VM_DESTROY", cmdW[xeIDPad](nrXeVMDestroy), DRM_IOCTL_XE_VM_DESTROY},
		{"VM_BIND", cmdW[xeVMBind](nrXeVMBind), DRM_IOCTL_XE_VM_BIND},
		{"EXEC_QUEUE_CREATE", cmdRW[xeExecQueueCreate](nrXeExecQueueCreate), DRM_IOCTL_XE_EXEC_QUEUE_CREATE},
		{"EXEC_QUEUE_DESTROY", cmdW[xeIDPad](nrXeExecQueueDestroy), DRM_IOCTL_XE_EXEC_QUEUE_DESTROY},
		{"EXEC_QUEUE_GET_PROPERTY", cmdRW[xeProperty](nrXeExecQueueGetProp), DRM_IOCTL_XE_EXEC_QUEUE_GET_PROPERTY},
		{"EXEC", cmdW[xeExec](nrXeExec), DRM_IOCTL_XE_EXEC},
		{"WAIT_USER_FENCE", cmdRW[xeWaitUserFence](nrXeWaitUserFence), DRM_IOCTL_XE_WAIT_USER_FENCE},
		{"sizeof bind op", unsafe.Sizeof(xeVMBindOp{}), sizeof_bind_op},
		{"sizeof sync", unsafe.Sizeof(xeSync{}), sizeof_sync},
		{"sizeof set property", unsafe.Sizeof(xeSetPropertyExt{}), sizeof_ext},
		{"sync addr", unsafe.Offsetof(xeSync{}.Addr), offset_sync_addr},
		{"sync timeline", unsafe.Offsetof(xeSync{}.Timeline), offset_sync_timeline},
		{"bind op flags", unsafe.Offsetof(xeVMBindOp{}.Flags), offset_op_flags},
		{"bind op userptr", unsafe.Offsetof(xeVMBindOp{}.ObjOffset), offset_op_userptr},
		{"bind syncs", unsafe.Offsetof(xeVMBind{}.Syncs), offset_bind_syncs},
		{"exec address", unsafe.Offsetof(xeExec{}.Address), offset_exec_address},
		{"fence timeout", unsafe.Offsetof(xeWaitUserFence{}.Timeout), offset_fence_timeout},
		{"fence value", unsafe.Offsetof(xeWaitUserFence{}.Value), offset_fence_value},
	} {
		if c.got != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, c.got, c.want)
		}
	}
}
