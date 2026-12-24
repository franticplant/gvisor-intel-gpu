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
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// boFile is the memmap.File behind application mappings of GPU buffers.
// Offsets are the driver's fake mmap offsets, each of which names one buffer.
type boFile struct {
	memmap.NoBufferedIOFallback
	fsutil.MmapFileRefs
	hostFD int32

	mu sync.Mutex `state:"nosave"`
	// offsets maps mmap offsets to buffers.
	offsets map[uint64]*boMap `state:"nosave"`
	// keep is set once a reference could not be attributed to a buffer. The
	// counts in offsets are then no proof that a mapping is unused, so all
	// sentry mappings stay until Close.
	keep bool `state:"nosave"`
}

type boMap struct {
	size     uint64
	internal uintptr // sentry mapping of the whole buffer, created on demand
	mapped   uint64  // size of internal
	refs     uint64  // referenced pages
	closed   bool    // the application has closed its handle
}

// add records that off now names a buffer of the given size.
func (f *boFile) add(off, size uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if size == 0 || off+size < off {
		return linuxerr.EINVAL
	}
	for o, b := range f.offsets {
		if off >= o+b.size || o >= off+size || (o == off && b.size == size) {
			continue
		}
		// Left by a buffer that is gone, whose range of offsets was reused. A
		// sentry mapping would have kept that buffer and its range alive.
		if b.internal != 0 {
			return linuxerr.EBUSY
		}
		f.keep = f.keep || b.refs != 0
		delete(f.offsets, o)
	}
	b := f.offsets[off]
	if b == nil {
		b = &boMap{size: size}
		f.offsets[off] = b
	}
	b.closed = false
	return nil
}

// remove is called before the host closes the buffer at off. A sentry mapping
// would keep the buffer's GPU memory allocated, so it must go as well, as soon
// as nothing uses it.
func (f *boFile) remove(off uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if b := f.offsets[off]; b != nil {
		b.closed = true
		f.reapLocked(off, b)
	}
}

func (f *boFile) reapLocked(off uint64, b *boMap) {
	if !b.closed || b.refs != 0 || f.keep {
		return
	}
	if b.internal != 0 {
		unmap(b.internal, b.mapped)
	}
	delete(f.offsets, off)
}

func (f *boFile) findLocked(fr memmap.FileRange) (uint64, *boMap) {
	if b := f.offsets[fr.Start]; b != nil && fr.Length() <= b.size {
		return fr.Start, b
	}
	for off, b := range f.offsets {
		if fr.Start >= off && fr.End <= off+b.size {
			return off, b
		}
	}
	return 0, nil
}

// IncRef implements memmap.File.IncRef.
func (f *boFile) IncRef(fr memmap.FileRange, memCgID uint32) {
	f.mu.Lock()
	if _, b := f.findLocked(fr); b != nil {
		b.refs += fr.Length() / hostarch.PageSize
	} else {
		f.keep = true
	}
	f.mu.Unlock()
	f.MmapFileRefs.IncRef(fr, memCgID)
}

// DecRef implements memmap.File.DecRef.
func (f *boFile) DecRef(fr memmap.FileRange) {
	f.mu.Lock()
	if off, b := f.findLocked(fr); b != nil {
		n := fr.Length() / hostarch.PageSize
		f.keep = f.keep || n > b.refs
		b.refs -= min(b.refs, n)
		f.reapLocked(off, b)
	}
	f.mu.Unlock()
	f.MmapFileRefs.DecRef(fr)
}

// MapInternal implements memmap.File.MapInternal.
func (f *boFile) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	if at.Execute {
		return safemem.BlockSeq{}, linuxerr.EACCES
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	off, b := f.findLocked(fr)
	if b == nil {
		return safemem.BlockSeq{}, linuxerr.EFAULT
	}
	if b.internal == 0 {
		// The driver only accepts mappings that start at the buffer's start.
		m, err := mapDevice(f.hostFD, off, b.size)
		if err != nil {
			return safemem.BlockSeq{}, err
		}
		b.internal, b.mapped = m, b.size
	}
	if fr.End-off > b.mapped {
		return safemem.BlockSeq{}, linuxerr.EFAULT
	}
	// Not "safe": a device mapping may fault, e.g. after a GPU reset.
	return safemem.BlockSeqOf(safemem.BlockFromUnsafePointer(addrPtr(b.internal+uintptr(fr.Start-off)), int(fr.Length()))), nil
}

func (f *boFile) MemoryType() hostarch.MemoryType      { return hostarch.MemoryTypeWriteCombine }
func (f *boFile) DataFD(memmap.FileRange) (int, error) { return int(f.hostFD), nil }
func (f *boFile) FD() int                              { return int(f.hostFD) }

// Close implements io.Closer; called once no application mapping is left.
func (f *boFile) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range f.offsets {
		if b.internal != 0 {
			unmap(b.internal, b.mapped)
		}
	}
	f.offsets = nil
	return unix.Close(int(f.hostFD))
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *renderFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	return vfs.GenericProxyDeviceConfigureMMap(&fd.vfsfd, fd, opts)
}

// Translate implements memmap.Mappable.Translate.
func (fd *renderFD) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	f := &fd.file
	f.mu.Lock()
	off, b := f.findLocked(memmap.FileRange{Start: required.Start, End: required.End})
	if b == nil {
		f.mu.Unlock()
		return nil, &memmap.BusError{Err: linuxerr.EFAULT}
	}
	src := optional.Intersect(memmap.MappableRange{Start: off, End: off + b.size})
	f.mu.Unlock()
	return []memmap.Translation{{Source: src, File: f, Offset: src.Start, Perms: hostarch.AnyAccess}}, nil
}

// application is what the commands need of the calling task's memory. Tests
// have their own.
type application interface {
	CopyInBytes(addr hostarch.Addr, dst []byte) (int, error)
	CopyOutBytes(addr hostarch.Addr, src []byte) (int, error)
	pin(start, size uint64, at hostarch.AccessType) (*pinned, error)
	pinWord(addr uint64, at hostarch.AccessType) (word, error)
}

type task struct{ *kernel.Task }

// pinned is application memory mapped contiguously into the sentry, where the
// driver can use it: the driver resolves user pointers in the address space of
// the process that calls it, which is the sentry.
type pinned struct {
	prs  []mm.PinnedRange
	addr uintptr
	size uint64
	refs int // GPU ranges that use it; protected by renderFD.objMu
}

func (t task) pin(start, size uint64, at hostarch.AccessType) (*pinned, error) {
	ar, ok := t.MemoryManager().CheckIORange(hostarch.Addr(start), int64(size))
	if !ok || size == 0 || !ar.IsPageAligned() {
		return nil, linuxerr.EINVAL
	}
	prs, err := t.MemoryManager().Pin(t.Task, ar, at, false /* ignorePermissions */)
	if err != nil {
		mm.Unpin(prs)
		return nil, err
	}
	p := &pinned{prs: prs, size: size}
	if p.addr, err = reserve(size); err != nil {
		mm.Unpin(prs)
		return nil, err
	}
	dst := p.addr
	for _, pr := range prs {
		ims, err := pr.File.MapInternal(pr.FileRange(), at)
		if err != nil {
			p.release()
			return nil, err
		}
		for ; !ims.IsEmpty(); ims = ims.Tail() {
			im := ims.Head()
			if err := duplicate(im.Addr(), uintptr(im.Len()), dst); err != nil {
				p.release()
				return nil, err
			}
			dst += uintptr(im.Len())
		}
	}
	return p, nil
}

// release frees p once the driver has dropped every GPU range that used it.
// Until then the driver may look up p.addr again at any time, and would find
// whatever the sentry has mapped there since.
func (p *pinned) release() {
	// munmap waits (through the driver's MMU notifier) until the GPU has
	// stopped using these pages, so unpin only afterwards.
	unmap(p.addr, p.size)
	mm.Unpin(p.prs)
}

// abandon is release for when the driver might still have a GPU range that
// uses p: the pages go, but the addresses are never used again.
func (p *pinned) abandon() {
	if err := block(p.addr, p.size); err != nil {
		log.Warningf("xeproxy: keeping %d bytes pinned: %v", p.size, err)
		return
	}
	mm.Unpin(p.prs)
}

// userptr is a GPU virtual address range backed by pinned memory.
type userptr struct {
	start, end uint64
	p          *pinned
}

// unbind removes [start, end) from the ranges in old. It returns those left
// and the memory no longer used. renderFD.objMu must be held.
func unbind(old []userptr, start, end uint64) (kept []userptr, free []*pinned) {
	kept = make([]userptr, 0, len(old)+1)
	for _, u := range old {
		if u.end <= start || u.start >= end {
			kept = append(kept, u)
			continue
		}
		if u.start < start {
			u.p.refs++
			kept = append(kept, userptr{u.start, start, u.p})
		}
		if u.end > end {
			u.p.refs++
			kept = append(kept, userptr{end, u.end, u.p})
		}
		if u.p.refs--; u.p.refs == 0 {
			free = append(free, u.p)
		}
	}
	return kept, free
}

func unref(us []userptr) []*pinned {
	_, free := unbind(us, 0, ^uint64(0))
	return free
}
