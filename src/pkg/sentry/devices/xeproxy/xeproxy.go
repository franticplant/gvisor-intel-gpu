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
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/devutil"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/gohacks"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

// Register registers the render node with the given minor.
func Register(vfsObj *vfs.VirtualFilesystem, minor uint32) error {
	if minor < RenderMinorBase || minor >= RenderMinorEnd {
		return fmt.Errorf("DRM minor %d is not a render node", minor)
	}
	if vfsObj.IsDeviceRegistered(vfs.CharDevice, DRMMajor, minor) {
		return nil
	}
	return vfsObj.RegisterDevice(vfs.CharDevice, DRMMajor, minor, &renderDevice{minor: minor}, &vfs.RegisterDeviceOptions{GroupName: "drm"})
}

type renderDevice struct{ minor uint32 }

// Open implements vfs.Device.Open.
func (dev *renderDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	devClient := devutil.GoferClientFromContext(ctx)
	if devClient == nil {
		return nil, linuxerr.ENOENT
	}
	hostFD, err := devClient.OpenAt(ctx, fmt.Sprintf("dri/renderD%d", dev.minor), opts.Flags)
	if err != nil {
		ctx.Warningf("xeproxy: opening renderD%d: %v", dev.minor, err)
		return nil, err
	}
	// Only the xe driver's commands are understood here.
	if name := driverName(int32(hostFD)); name != "xe" {
		ctx.Warningf("xeproxy: renderD%d uses driver %q, not xe", dev.minor, name)
		unix.Close(hostFD)
		return nil, linuxerr.ENODEV
	}
	fd := &renderFD{
		hostFD:  int32(hostFD),
		vms:     make(map[uint32][]userptr),
		queues:  make(map[uint32]struct{}),
		buffers: make(map[uint32]uint64),
	}
	fd.file.hostFD = int32(hostFD)
	fd.file.offsets = make(map[uint64]*boMap)
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{UseDentryMetadata: true, SpecialFile: true}); err != nil {
		unix.Close(hostFD)
		return nil, err
	}
	return &fd.vfsfd, nil
}

// renderFD is an open render node.
type renderFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
	memmap.MappableNoTrackMappings
	memmap.MappableNoHugepages

	hostFD int32
	file   boFile

	relay sync.WaitGroup // the relayFences goroutine

	// objMu is held by every command that creates, changes or destroys a
	// driver object, from before the host is asked until the fields below
	// reflect the answer. Otherwise two racing commands could be recorded in
	// a different order than the driver ran them, and the sentry would free
	// memory that the GPU still uses, or misjudge the size of a buffer.
	// Nothing that runs under a MemoryManager lock may take it.
	objMu   sync.Mutex
	vms     map[uint32][]userptr // by VM ID; protected by objMu
	queues  map[uint32]struct{}  // exec queue IDs; protected by objMu
	buffers map[uint32]uint64    // sizes by GEM handle; protected by objMu

	mu       sync.Mutex // may be taken while holding objMu
	fences   []*bindFence
	relaying bool
	closed   bool
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *renderFD) Release(context.Context) {
	fd.mu.Lock()
	fd.closed = true
	fd.mu.Unlock()
	fd.relay.Wait()

	// The host file can outlive this one, as application mappings hold it, and
	// so would its VMs. Destroy them before freeing the memory they refer to.
	// A VM cannot be destroyed while it has queues.
	fd.objMu.Lock()
	defer fd.objMu.Unlock()
	for q := range fd.queues {
		hostIoctl(fd.hostFD, cmdW[xeIDPad](nrXeExecQueueDestroy), &xeIDPad{ID: q})
	}
	for vm, us := range fd.vms {
		_, err := hostIoctl(fd.hostFD, cmdW[xeIDPad](nrXeVMDestroy), &xeIDPad{ID: vm})
		for _, p := range unref(us) {
			if err != nil {
				p.abandon()
			} else {
				p.release()
			}
		}
	}
	fd.vms, fd.queues = nil, nil
	fd.file.Closer = &fd.file
	fd.file.MappableRelease() // closes hostFD once no mapping is left
}

// call is one ioctl of an application.
type call struct {
	t    *kernel.Task
	app  application // t, as far as its memory is concerned
	fd   *renderFD
	addr hostarch.Addr
	size uint32
	pin  runtime.Pinner // host-visible buffers
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
func (fd *renderFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	cmd := args[1].Uint()
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		panic("Ioctl should be called from a task context")
	}
	if (cmd>>linux.IOC_TYPESHIFT)&0xff != 'd' {
		return 0, linuxerr.ENOTTY
	}
	h := handlers[linux.IOC_NR(cmd)]
	if h == nil {
		ctx.Debugf("xeproxy: unsupported ioctl %#x", cmd)
		return 0, linuxerr.EINVAL
	}
	c := &call{t: t, app: task{t}, fd: fd, addr: args[2].Pointer(), size: linux.IOC_SIZE(cmd)}
	defer c.pin.Unpin()
	n, err := h(c)
	if err != nil {
		ctx.Debugf("xeproxy: ioctl %#x: %v", cmd, err)
	}
	return n, err
}

var handlers map[uint32]func(*call) (uintptr, error)

func init() {
	// Exactly the commands that compute workloads (PyTorch, Level Zero,
	// OpenCL) were recorded using. Everything else, such as sharing buffers
	// or syncobjs, performance counters and debugging, does not exist here.
	handlers = map[uint32]func(*call) (uintptr, error){
		nrVersion:            version,
		nrGemClose:           gemClose,
		nrXeDeviceQuery:      deviceQuery,
		nrXeGemCreate:        gemCreate,
		nrXeGemMmapOffset:    gemMmapOffset,
		nrXeVMCreate:         vmCreate,
		nrXeVMDestroy:        vmDestroy,
		nrXeVMBind:           vmBind,
		nrXeExecQueueCreate:  execQueueCreate,
		nrXeExecQueueDestroy: execQueueDestroy,
		nrXeExecQueueGetProp: execQueueGetProperty,
		nrXeExec:             exec,
		nrXeWaitUserFence:    waitUserFence,
	}
}

func in[T any](c *call) (*T, error) {
	p := new(T)
	return p, copyIn(c.app, c.addr, c.size, p)
}

func driverName(hostFD int32) string {
	name := make([]byte, 16)
	var pin runtime.Pinner
	defer pin.Unpin()
	v := drmVersion{NameLen: uint64(len(name)), Name: hostPtr(&pin, name)}
	if _, err := hostIoctl(hostFD, cmdRW[drmVersion](nrVersion), &v); err != nil || v.NameLen > uint64(len(name)) {
		return ""
	}
	return string(name[:v.NameLen])
}

func version(c *call) (uintptr, error) {
	p, err := in[drmVersion](c)
	if err != nil {
		return 0, err
	}
	h := *p
	var bufs [3][]byte
	for i, f := range []struct{ n, ptr *uint64 }{{&h.NameLen, &h.Name}, {&h.DateLen, &h.Date}, {&h.DescLen, &h.Desc}} {
		if *f.ptr == 0 {
			*f.n = 0
		}
		bufs[i] = make([]byte, min(*f.n, 256))
		*f.n = uint64(len(bufs[i]))
		*f.ptr = hostPtr(&c.pin, bufs[i])
	}
	n, err := hostIoctl(c.fd.hostFD, cmdRW[drmVersion](nrVersion), &h)
	if err != nil {
		return n, err
	}
	for i, f := range []struct{ ptr, n uint64 }{{p.Name, h.NameLen}, {p.Date, h.DateLen}, {p.Desc, h.DescLen}} {
		if err := copyOutSlice(c.app, f.ptr, bufs[i][:min(f.n, uint64(len(bufs[i])))]); err != nil {
			return 0, err
		}
	}
	h.Name, h.Date, h.Desc = p.Name, p.Date, p.Desc
	return n, copyOut(c.app, c.addr, c.size, &h)
}

// monoOffset is what to add to the application's CLOCK_MONOTONIC to get the
// host's.
func (c *call) monoOffset() int64 {
	return gohacks.Nanotime() - c.t.Kernel().MonotonicClock().Now().Nanoseconds()
}

func deviceQuery(c *call) (uintptr, error) {
	p, err := in[xeDeviceQuery](c)
	if err != nil {
		return 0, err
	}
	if p.Extensions != 0 || p.Size > maxQuery || p.Query > queryLast || p.Reserved != [2]uint64{} {
		return 0, linuxerr.EINVAL
	}
	h := *p
	buf := make([]uint64, (p.Size+7)/8)
	b := sliceBytes(buf)[:p.Size]
	if p.Size != 0 {
		if _, err := c.app.CopyInBytes(hostarch.Addr(p.Data), b); err != nil {
			return 0, err
		}
	}
	h.Data = hostPtr(&c.pin, buf)
	n, err := hostIoctl(c.fd.hostFD, cmdRW[xeDeviceQuery](nrXeDeviceQuery), &h)
	if err != nil {
		return n, err
	}
	if p.Size != 0 {
		switch p.Query {
		case queryConfig:
			// num_params, pad, info[]; info[1] is the flags.
			if len(buf) >= 3 {
				buf[2] &^= configHasCPUAddrMirror
			}
		case queryEngineCycles:
			// eci, {clockid, width}, engine_cycles, cpu_timestamp, cpu_delta
			if len(buf) < 5 {
				break
			}
			if clock := uint32(buf[1]); clock == unix.CLOCK_MONOTONIC || clock == unix.CLOCK_MONOTONIC_RAW || clock == unix.CLOCK_BOOTTIME {
				buf[3] -= uint64(c.monoOffset())
			}
		}
		if _, err := c.app.CopyOutBytes(hostarch.Addr(p.Data), b); err != nil {
			return 0, err
		}
	}
	h.Data = p.Data
	return n, copyOut(c.app, c.addr, c.size, &h)
}

// extensions copies in a chain of set-property extensions of a queue and
// returns its host address. Only properties known to be plain numbers pass:
// the driver takes the value of some others (3, the hang replay state) as a
// pointer, which it would follow in the sentry's memory.
func (c *call) extensions(addr uint64) (uint64, error) {
	if addr == 0 {
		return 0, nil
	}
	exts := make([]xeSetPropertyExt, 0, maxExts)
	for addr != 0 {
		if len(exts) == maxExts {
			return 0, linuxerr.E2BIG
		}
		e, err := copyInSlice[xeSetPropertyExt](c.app, addr, 1)
		if err != nil {
			return 0, err
		}
		if e[0].Name != 0 || (e[0].Property != queuePriority && e[0].Property != queueTimeslice) || e[0].Reserved != [2]uint64{} {
			return 0, linuxerr.EINVAL
		}
		addr = e[0].Next
		exts = append(exts, e[0])
	}
	for i := range exts {
		exts[i].Next = 0
		if i+1 < len(exts) {
			exts[i].Next = hostPtr(&c.pin, exts[i+1:])
		}
	}
	return hostPtr(&c.pin, exts), nil
}

func gemCreate(c *call) (uintptr, error) {
	p, err := in[xeGemCreate](c)
	if err != nil {
		return 0, err
	}
	// The only extension is for protected content.
	if p.Extensions != 0 || p.Reserved != [2]uint64{} {
		return 0, linuxerr.EINVAL
	}
	c.fd.objMu.Lock()
	n, err := hostIoctl(c.fd.hostFD, cmdRW[xeGemCreate](nrXeGemCreate), p)
	if err == nil {
		c.fd.buffers[p.Handle] = p.Size
	}
	c.fd.objMu.Unlock()
	if err != nil {
		return n, err
	}
	return n, copyOut(c.app, c.addr, c.size, p)
}

func gemClose(c *call) (uintptr, error) {
	p, err := in[drmGemClose](c)
	if err != nil {
		return 0, err
	}
	c.fd.objMu.Lock()
	defer c.fd.objMu.Unlock()
	if _, ok := c.fd.buffers[p.Handle]; !ok {
		return 0, linuxerr.EINVAL
	}
	off := xeGemMmapOffset{Handle: p.Handle}
	if _, err := hostIoctl(c.fd.hostFD, cmdRW[xeGemMmapOffset](nrXeGemMmapOffset), &off); err == nil {
		c.fd.file.remove(off.Offset)
	}
	delete(c.fd.buffers, p.Handle)
	return hostIoctl(c.fd.hostFD, cmdW[drmGemClose](nrGemClose), p)
}

func gemMmapOffset(c *call) (uintptr, error) {
	p, err := in[xeGemMmapOffset](c)
	if err != nil {
		return 0, err
	}
	// The PCI barrier page only allows write-only mappings, which gVisor
	// cannot make. Applications handle its absence, as on older kernels.
	if p.Extensions != 0 || p.Flags != 0 || p.Reserved != [2]uint64{} {
		return 0, linuxerr.EINVAL
	}
	c.fd.objMu.Lock()
	size, ok := c.fd.buffers[p.Handle]
	if !ok {
		c.fd.objMu.Unlock()
		return 0, linuxerr.ENOENT
	}
	n, err := hostIoctl(c.fd.hostFD, cmdRW[xeGemMmapOffset](nrXeGemMmapOffset), p)
	if err == nil {
		err = c.fd.file.add(p.Offset, size)
	}
	c.fd.objMu.Unlock()
	if err != nil {
		return n, err
	}
	return n, copyOut(c.app, c.addr, c.size, p)
}

func vmCreate(c *call) (uintptr, error) {
	p, err := in[xeVMCreate](c)
	if err != nil {
		return 0, err
	}
	if p.Extensions != 0 || p.Reserved != [2]uint64{} {
		return 0, linuxerr.EINVAL
	}
	c.fd.objMu.Lock()
	n, err := hostIoctl(c.fd.hostFD, cmdRW[xeVMCreate](nrXeVMCreate), p)
	if err == nil {
		c.fd.vms[p.VMID] = nil
	}
	c.fd.objMu.Unlock()
	if err != nil {
		return n, err
	}
	return n, copyOut(c.app, c.addr, c.size, p)
}

func vmDestroy(c *call) (uintptr, error) {
	p, err := in[xeIDPad](c)
	if err != nil {
		return 0, err
	}
	c.fd.objMu.Lock()
	us, ok := c.fd.vms[p.ID]
	if !ok {
		c.fd.objMu.Unlock()
		return 0, linuxerr.ENOENT
	}
	n, err := hostIoctl(c.fd.hostFD, cmdW[xeIDPad](nrXeVMDestroy), p)
	if err != nil {
		c.fd.objMu.Unlock()
		return n, err
	}
	delete(c.fd.vms, p.ID)
	free := unref(us)
	c.fd.objMu.Unlock()
	for _, p := range free {
		p.release()
	}
	return n, nil
}

func (c *call) syncs(addr uint64, n uint32) ([]xeSync, error) {
	if n > maxSyncs {
		return nil, linuxerr.EINVAL
	}
	s, err := copyInSlice[xeSync](c.app, addr, int(n))
	if err != nil {
		return nil, err
	}
	for i := range s {
		// Syncobjs cannot be made here, so only user fences are left.
		if s[i].Extensions != 0 || s[i].Type != syncUserFence || s[i].Reserved != [2]uint64{} {
			return nil, linuxerr.EINVAL
		}
	}
	return s, nil
}

func vmBind(c *call) (_ uintptr, retErr error) {
	p, err := in[xeVMBind](c)
	if err != nil {
		return 0, err
	}
	if p.Extensions != 0 || p.NumBinds > maxBinds || p.Reserved != [2]uint64{} {
		return 0, linuxerr.EINVAL
	}
	h := *p
	ops := []xeVMBindOp{p.Bind}
	if p.NumBinds != 1 {
		if ops, err = copyInSlice[xeVMBindOp](c.app, p.Bind.Extensions, int(p.NumBinds)); err != nil {
			return 0, err
		}
	}
	pins := make([]*pinned, len(ops))
	asked := false // the driver has seen the addresses
	defer func() {
		if retErr == nil {
			return
		}
		for _, p := range pins {
			if p == nil {
				continue
			}
			if asked {
				p.abandon() // in case it kept some
			} else {
				p.release()
			}
		}
	}()
	for i := range ops {
		op := &ops[i]
		// Of the flags left out, one mirrors the caller's address space,
		// which would be gVisor's own.
		if op.Extensions != 0 || op.Op > bindOpPrefetch || op.Flags&^bindFlagsAllowed != 0 || op.Reserved != [3]uint64{} {
			return 0, linuxerr.EINVAL
		}
		if op.Op != bindOpMapUserptr {
			continue
		}
		at := hostarch.ReadWrite
		if op.Flags&bindFlagReadonly != 0 {
			at = hostarch.Read
		}
		if pins[i], err = c.app.pin(op.ObjOffset, op.Range, at); err != nil {
			return 0, err
		}
		op.ObjOffset = uint64(pins[i].addr)
	}
	if p.NumBinds == 1 {
		h.Bind = ops[0]
	} else {
		h.Bind.Extensions = hostPtr(&c.pin, ops)
	}

	syncs, err := c.syncs(p.Syncs, p.NumSyncs)
	if err != nil {
		return 0, err
	}
	var fences []*bindFence
	defer func() {
		if retErr != nil {
			for _, f := range fences {
				f.cancel()
			}
		}
	}()
	for i := range syncs {
		f, err := newBindFence(c.app, syncs[i].Addr, syncs[i].Timeline)
		if err != nil {
			return 0, err
		}
		fences = append(fences, f)
		syncs[i].Addr = f.slot.hostAddr()
	}
	h.Syncs = hostPtr(&c.pin, syncs)

	fd := c.fd
	fd.objMu.Lock()
	us, ok := fd.vms[p.VMID]
	if !ok {
		fd.objMu.Unlock()
		return 0, linuxerr.ENOENT
	}
	asked = true
	n, err := hostIoctl(fd.hostFD, cmdW[xeVMBind](nrXeVMBind), &h)
	if err != nil {
		fd.objMu.Unlock()
		return n, err
	}
	var free, f []*pinned
	for i := range ops {
		op := &ops[i]
		if op.Op != bindOpMap && op.Op != bindOpMapUserptr && op.Op != bindOpUnmap {
			continue
		}
		us, f = unbind(us, op.Addr, op.Addr+op.Range)
		free = append(free, f...)
		if pins[i] != nil {
			pins[i].refs = 1
			us = append(us, userptr{op.Addr, op.Addr + op.Range, pins[i]})
		}
	}
	fd.vms[p.VMID] = us
	fd.addFences(fences)
	fd.objMu.Unlock()
	for _, p := range free {
		p.release()
	}
	return n, nil
}

func execQueueCreate(c *call) (uintptr, error) {
	p, err := in[xeExecQueueCreate](c)
	if err != nil {
		return 0, err
	}
	num := int(p.Width) * int(p.NumPlacements)
	if num > maxInstances || p.Reserved != [2]uint64{} {
		return 0, linuxerr.EINVAL
	}
	h := *p
	if h.Extensions, err = c.extensions(p.Extensions); err != nil {
		return 0, err
	}
	inst, err := copyInSlice[uint64](c.app, p.Instances, num)
	if err != nil {
		return 0, err
	}
	h.Instances = hostPtr(&c.pin, inst)
	c.fd.objMu.Lock()
	n, err := hostIoctl(c.fd.hostFD, cmdRW[xeExecQueueCreate](nrXeExecQueueCreate), &h)
	if err == nil {
		c.fd.queues[h.ExecQueueID] = struct{}{}
	}
	c.fd.objMu.Unlock()
	if err != nil {
		return n, err
	}
	h.Extensions, h.Instances = p.Extensions, p.Instances
	return n, copyOut(c.app, c.addr, c.size, &h)
}

func execQueueDestroy(c *call) (uintptr, error) {
	p, err := in[xeIDPad](c)
	if err != nil {
		return 0, err
	}
	c.fd.objMu.Lock()
	defer c.fd.objMu.Unlock()
	n, err := hostIoctl(c.fd.hostFD, cmdW[xeIDPad](nrXeExecQueueDestroy), p)
	if err == nil {
		delete(c.fd.queues, p.ID)
	}
	return n, err
}

func execQueueGetProperty(c *call) (uintptr, error) {
	p, err := in[xeProperty](c)
	if err != nil {
		return 0, err
	}
	if p.Extensions != 0 || p.Property != queueGetBan || p.Reserved != [2]uint64{} {
		return 0, linuxerr.EINVAL
	}
	n, err := hostIoctl(c.fd.hostFD, cmdRW[xeProperty](nrXeExecQueueGetProp), p)
	if err != nil {
		return n, err
	}
	return n, copyOut(c.app, c.addr, c.size, p)
}

func exec(c *call) (uintptr, error) {
	p, err := in[xeExec](c)
	if err != nil {
		return 0, err
	}
	if p.Extensions != 0 || p.NumBatchBuffer > maxInstances || p.Reserved != [2]uint64{} {
		return 0, linuxerr.EINVAL
	}
	// User fences of an exec are GPU addresses, so nothing to translate.
	syncs, err := c.syncs(p.Syncs, p.NumSyncs)
	if err != nil {
		return 0, err
	}
	p.Syncs = hostPtr(&c.pin, syncs)
	if p.NumBatchBuffer > 1 {
		addrs, err := copyInSlice[uint64](c.app, p.Address, int(p.NumBatchBuffer))
		if err != nil {
			return 0, err
		}
		p.Address = hostPtr(&c.pin, addrs)
	}
	return hostIoctl(c.fd.hostFD, cmdW[xeExec](nrXeExec), p)
}
