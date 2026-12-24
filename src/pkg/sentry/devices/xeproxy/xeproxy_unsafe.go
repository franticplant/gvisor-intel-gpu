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
	"runtime"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/safecopy"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

func bytesOf[T any](p *T) []byte { return unsafe.Slice((*byte)(unsafe.Pointer(p)), unsafe.Sizeof(*p)) }

func sliceBytes[T any](s []T) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(&s[0])), uintptr(len(s))*unsafe.Sizeof(s[0]))
}

// Like the DRM core, accept a parameter struct shorter or longer than ours:
// missing bytes read as zero, extra bytes are ignored.
func copyIn[T any](t application, addr hostarch.Addr, size uint32, p *T) error {
	b := bytesOf(p)
	if int(size) < len(b) {
		b = b[:size]
	}
	_, err := t.CopyInBytes(addr, b)
	return err
}

func copyOut[T any](t application, addr hostarch.Addr, size uint32, p *T) error {
	b := bytesOf(p)
	if int(size) < len(b) {
		b = b[:size]
	}
	_, err := t.CopyOutBytes(addr, b)
	return err
}

func copyInSlice[T any](t application, addr uint64, n int) ([]T, error) {
	s := make([]T, n)
	if n == 0 {
		return s, nil
	}
	_, err := t.CopyInBytes(hostarch.Addr(addr), sliceBytes(s))
	return s, err
}

func copyOutSlice[T any](t application, addr uint64, s []T) error {
	if len(s) == 0 {
		return nil
	}
	_, err := t.CopyOutBytes(hostarch.Addr(addr), sliceBytes(s))
	return err
}

func iow(dir, nr uint32, size uintptr) uintptr {
	return uintptr(linux.IOC(dir, 'd', nr, uint32(size)))
}

func cmdRW[T any](nr uint32) uintptr {
	var v T
	return iow(linux.IOC_READ|linux.IOC_WRITE, nr, unsafe.Sizeof(v))
}

func cmdW[T any](nr uint32) uintptr {
	var v T
	return iow(linux.IOC_WRITE, nr, unsafe.Sizeof(v))
}

// sysIoctl is the ioctl system call. Tests put a pretend driver here.
var sysIoctl = func(fd int32, cmd uintptr, p unsafe.Pointer) (uintptr, unix.Errno) {
	n, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), cmd, uintptr(p))
	return n, errno
}

// hostIoctl issues cmd on the host. It may block (bounded by the caller), so
// it tells the Go scheduler. Buffers that *p points to must be kept alive by
// the caller.
func hostIoctl[T any](fd int32, cmd uintptr, p *T) (uintptr, error) {
	for {
		n, errno := sysIoctl(fd, cmd, unsafe.Pointer(p))
		if errno == unix.EINTR {
			continue // the Go runtime's preemption signals; callers handle task interruption
		}
		if errno != 0 {
			return n, errno
		}
		return n, nil
	}
}

func loadUint64(addr uintptr) uint64 { return atomic.LoadUint64((*uint64)(unsafe.Pointer(addr))) }

func reserve(length uint64) (uintptr, error) {
	m, _, errno := unix.RawSyscall6(unix.SYS_MMAP, 0, uintptr(length), unix.PROT_NONE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS, ^uintptr(0), 0)
	if errno != 0 {
		return 0, errno
	}
	return m, nil
}

func unmap(addr uintptr, length uint64) {
	unix.Syscall(unix.SYS_MUNMAP, addr, uintptr(length), 0)
}

// block replaces a mapping by one that cannot be accessed.
func block(addr uintptr, length uint64) error {
	if _, _, errno := unix.Syscall6(unix.SYS_MMAP, addr, uintptr(length), unix.PROT_NONE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_FIXED, ^uintptr(0), 0); errno != 0 {
		return errno
	}
	return nil
}

func mapDevice(fd int32, off, length uint64) (uintptr, error) {
	m, _, errno := unix.Syscall6(unix.SYS_MMAP, 0, uintptr(length), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED, uintptr(fd), uintptr(off))
	if errno != 0 {
		return 0, errno
	}
	return m, nil
}

// duplicate maps the shared memory at src a second time, at dst.
func duplicate(src, length, dst uintptr) error {
	if _, _, errno := unix.RawSyscall6(unix.SYS_MREMAP, src, 0, length, linux.MREMAP_MAYMOVE|linux.MREMAP_FIXED, dst, 0); errno != 0 {
		return errno
	}
	return nil
}

func addrPtr(a uintptr) unsafe.Pointer { return unsafe.Pointer(a) }

var _ memmap.File = (*boFile)(nil)

// hostPtr returns the address of s for the host to use. s stays in place until
// pin.Unpin.
func hostPtr[T any](pin *runtime.Pinner, s []T) uint64 {
	if len(s) == 0 {
		return 0
	}
	pin.Pin(&s[0])
	return uint64(uintptr(unsafe.Pointer(&s[0])))
}

func storeUint64(addr uintptr, v uint64) { atomic.StoreUint64((*uint64)(unsafe.Pointer(addr)), v) }

// safeStoreUint64 stores to memory that may fault.
func safeStoreUint64(addr uintptr, v uint64) {
	if _, err := safecopy.SwapUint64(unsafe.Pointer(addr), v); err != nil {
		log.Warningf("xeproxy: writing a user fence: %v", err)
	}
}

func anonPage() (uintptr, error) {
	m, _, errno := unix.RawSyscall6(unix.SYS_MMAP, 0, hostarch.PageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS, ^uintptr(0), 0)
	if errno != 0 {
		return 0, errno
	}
	return m, nil
}
