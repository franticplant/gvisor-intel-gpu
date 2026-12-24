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
	"math/rand"
	"reflect"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
)

// The pretend application's memory is [appStart, appEnd). Linux gives no
// process memory below 64 KiB, so an address in there that reaches the driver
// is an application pointer that was passed on instead of replaced.
const (
	appStart = 0x1000
	appEnd   = 0x10000
)

// fakeApp implements application.
type fakeApp struct {
	t    testing.TB
	mem  [appEnd]byte
	mu   sync.Mutex
	pins []*pinned
}

func (a *fakeApp) ok(addr hostarch.Addr, n int) bool {
	return addr >= appStart && addr < appEnd && n <= int(appEnd-addr)
}

func (a *fakeApp) CopyInBytes(addr hostarch.Addr, dst []byte) (int, error) {
	if len(dst) != 0 && !a.ok(addr, len(dst)) {
		return 0, unix.EFAULT
	}
	return copy(dst, a.mem[min(addr, appEnd):]), nil
}

func (a *fakeApp) CopyOutBytes(addr hostarch.Addr, src []byte) (int, error) {
	if len(src) != 0 && !a.ok(addr, len(src)) {
		return 0, unix.EFAULT
	}
	return copy(a.mem[min(addr, appEnd):], src), nil
}

func (a *fakeApp) pin(start, size uint64, _ hostarch.AccessType) (*pinned, error) {
	if size == 0 || size > 16*hostarch.PageSize || size%hostarch.PageSize != 0 || start%hostarch.PageSize != 0 {
		return nil, unix.EINVAL
	}
	addr, err := reserve(size)
	if err != nil {
		return nil, err
	}
	p := &pinned{addr: addr, size: size}
	a.mu.Lock()
	a.pins = append(a.pins, p)
	a.mu.Unlock()
	return p, nil
}

func (a *fakeApp) pinWord(addr uint64, _ hostarch.AccessType) (word, error) {
	if addr%8 != 0 || !a.ok(hostarch.Addr(addr), 8) {
		return word{}, unix.EFAULT
	}
	page, err := anonPage()
	return word{addr: page}, err
}

// taken reports whether something is mapped at p, so that the kernel would not
// give its address to a new mapping.
func taken(t testing.TB, p *pinned) bool {
	m, _, errno := unix.Syscall6(unix.SYS_MMAP, p.addr, uintptr(p.size), unix.PROT_NONE,
		unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_FIXED_NOREPLACE, ^uintptr(0), 0)
	if errno == unix.EEXIST {
		return true
	}
	if errno != 0 {
		t.Fatal(errno)
	}
	unmap(m, p.size)
	return false
}

// fakeDriver stands in for the xe driver. Like the real one it gives out the
// lowest free ID. It fails the test when it sees what the proxy must never send.
type fakeDriver struct {
	t       testing.TB
	fd      *renderFD
	mu      sync.Mutex
	buffers map[uint32]uint64
	vms     map[uint32]bool
	queues  map[uint32]uint32 // to VM
	calls   int
	// before runs ahead of each command; an error is returned instead.
	before func(cmd uintptr) unix.Errno
}

func newFake(t testing.TB) (*renderFD, *fakeDriver, *fakeApp) {
	host, err := unix.MemfdCreate("xe", 0)
	if err != nil {
		t.Fatal(err)
	}
	fd := &renderFD{hostFD: int32(host), vms: map[uint32][]userptr{}, queues: map[uint32]struct{}{}, buffers: map[uint32]uint64{}}
	fd.file.hostFD, fd.file.offsets = int32(host), map[uint64]*boMap{}
	d := &fakeDriver{t: t, fd: fd, buffers: map[uint32]uint64{}, vms: map[uint32]bool{}, queues: map[uint32]uint32{}}
	real := sysIoctl
	sysIoctl = d.ioctl
	t.Cleanup(func() { sysIoctl = real })
	return fd, d, &fakeApp{t: t}
}

func lowest[V any](m map[uint32]V) uint32 {
	id := uint32(1)
	for {
		if _, ok := m[id]; !ok {
			return id
		}
		id++
	}
}

func (d *fakeDriver) noAppPointer(what string, addrs ...uint64) {
	for _, a := range addrs {
		if a != 0 && a < appEnd {
			d.t.Errorf("%s: the application's pointer %#x reached the driver", what, a)
		}
	}
}

// at returns the sentry memory that the proxy passed by address.
func at[T any](addr uint64, n uint32) []T {
	if n == 0 || addr < appEnd {
		return nil
	}
	return unsafe.Slice(*(**T)(unsafe.Pointer(&addr)), n)
}

func (d *fakeDriver) ioctl(_ int32, cmd uintptr, arg unsafe.Pointer) (uintptr, unix.Errno) {
	switch cmd {
	case cmdRW[xeWaitUserFence](nrXeWaitUserFence), cmdRW[drmVersion](nrVersion), cmdRW[xeDeviceQuery](nrXeDeviceQuery), cmdW[xeExec](nrXeExec), cmdRW[xeProperty](nrXeExecQueueGetProp):
	default:
		// Whatever changes an object must be recorded before the next
		// command can run.
		if d.fd.objMu.TryLock() {
			d.fd.objMu.Unlock()
			d.t.Errorf("command %#x sent without holding objMu", cmd)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls++
	if d.before != nil {
		if errno := d.before(cmd); errno != 0 {
			return 0, errno
		}
	}
	switch cmd {
	case cmdRW[drmVersion](nrVersion):
		p := (*drmVersion)(arg)
		d.noAppPointer("version", p.Name, p.Date, p.Desc)
	case cmdRW[xeDeviceQuery](nrXeDeviceQuery):
		p := (*xeDeviceQuery)(arg)
		d.noAppPointer("query", p.Extensions, p.Data)
	case cmdRW[xeGemCreate](nrXeGemCreate):
		p := (*xeGemCreate)(arg)
		d.noAppPointer("create", p.Extensions)
		if p.Size == 0 || p.Size%hostarch.PageSize != 0 {
			return 0, unix.EINVAL
		}
		p.Handle = lowest(d.buffers)
		d.buffers[p.Handle] = p.Size
	case cmdRW[xeGemMmapOffset](nrXeGemMmapOffset):
		p := (*xeGemMmapOffset)(arg)
		d.noAppPointer("mmap offset", p.Extensions)
		if _, ok := d.buffers[p.Handle]; !ok {
			return 0, unix.ENOENT
		}
		p.Offset = uint64(p.Handle) << 40
	case cmdW[drmGemClose](nrGemClose):
		p := (*drmGemClose)(arg)
		if _, ok := d.buffers[p.Handle]; !ok {
			return 0, unix.EINVAL
		}
		delete(d.buffers, p.Handle)
	case cmdRW[xeVMCreate](nrXeVMCreate):
		p := (*xeVMCreate)(arg)
		d.noAppPointer("vm create", p.Extensions)
		p.VMID = lowest(d.vms)
		d.vms[p.VMID] = true
	case cmdW[xeIDPad](nrXeVMDestroy):
		p := (*xeIDPad)(arg)
		if !d.vms[p.ID] {
			return 0, unix.ENOENT
		}
		for _, vm := range d.queues {
			if vm == p.ID {
				return 0, unix.EBUSY
			}
		}
		delete(d.vms, p.ID)
	case cmdW[xeVMBind](nrXeVMBind):
		p := (*xeVMBind)(arg)
		d.noAppPointer("bind", p.Extensions, p.Syncs)
		ops := []xeVMBindOp{p.Bind}
		if p.NumBinds != 1 {
			d.noAppPointer("bind vector", p.Bind.Extensions)
			ops = at[xeVMBindOp](p.Bind.Extensions, p.NumBinds)
		}
		for _, op := range ops {
			if p.NumBinds != 1 || op.Extensions != p.Bind.Extensions {
				d.noAppPointer("bind op", op.Extensions)
			}
			if op.Op == bindOpMapUserptr {
				d.noAppPointer("userptr", op.ObjOffset)
			}
			if op.Flags&^bindFlagsAllowed != 0 {
				d.t.Errorf("bind flags %#x reached the driver", op.Flags)
			}
		}
		for _, s := range at[xeSync](p.Syncs, p.NumSyncs) {
			d.noAppPointer("bind fence", s.Extensions, s.Addr)
			storeUint64(uintptr(s.Addr), s.Timeline)
		}
	case cmdRW[xeExecQueueCreate](nrXeExecQueueCreate):
		p := (*xeExecQueueCreate)(arg)
		d.noAppPointer("queue", p.Extensions, p.Instances)
		for e := p.Extensions; e >= appEnd; {
			ext := at[xeSetPropertyExt](e, 1)[0]
			d.noAppPointer("queue property", ext.Next)
			if ext.Property != queuePriority && ext.Property != queueTimeslice {
				d.t.Errorf("queue property %d reached the driver", ext.Property)
			}
			e = ext.Next
		}
		if !d.vms[p.VMID] {
			return 0, unix.ENOENT
		}
		p.ExecQueueID = lowest(d.queues)
		d.queues[p.ExecQueueID] = p.VMID
	case cmdW[xeIDPad](nrXeExecQueueDestroy):
		p := (*xeIDPad)(arg)
		if _, ok := d.queues[p.ID]; !ok {
			return 0, unix.ENOENT
		}
		delete(d.queues, p.ID)
	case cmdW[xeExec](nrXeExec):
		p := (*xeExec)(arg)
		d.noAppPointer("exec", p.Extensions, p.Syncs)
		if p.NumBatchBuffer > 1 {
			d.noAppPointer("exec batches", p.Address)
		}
	case cmdRW[xeProperty](nrXeExecQueueGetProp):
		d.noAppPointer("property", (*xeProperty)(arg).Extensions)
	case cmdRW[xeWaitUserFence](nrXeWaitUserFence):
		d.noAppPointer("wait", (*xeWaitUserFence)(arg).Addr)
	default:
		d.t.Errorf("unknown command %#x reached the driver", cmd)
	}
	return 0, 0
}

// do runs one command with p as its parameters, at the start of a's memory.
func do[T any](fd *renderFD, a application, nr uint32, p *T) error {
	return doAt(fd, a, nr, appStart, p)
}

func doAt[T any](fd *renderFD, a application, nr uint32, addr hostarch.Addr, p *T) error {
	if _, err := a.CopyOutBytes(addr, bytesOf(p)); err != nil {
		return err
	}
	c := &call{app: a, fd: fd, addr: addr, size: uint32(unsafe.Sizeof(*p))}
	defer c.pin.Unpin()
	if _, err := handlers[nr](c); err != nil {
		return err
	}
	_, err := a.CopyInBytes(addr, bytesOf(p))
	return err
}

// Commands race for the same few IDs. Afterwards the proxy must know exactly
// what the driver has: a wrong size gives the application memory beyond a
// buffer, a wrong VM frees memory that the GPU still uses.
func TestRacingCommands(t *testing.T) {
	fd, d, _ := newFake(t)
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, r := &fakeApp{t: t}, rand.New(rand.NewSource(int64(w)))
			for range 3000 {
				id := uint32(1 + r.Intn(6))
				switch r.Intn(6) {
				case 0, 1:
					do(fd, a, nrXeGemCreate, &xeGemCreate{Size: uint64(1+r.Intn(8)) * hostarch.PageSize})
				case 2:
					do(fd, a, nrGemClose, &drmGemClose{Handle: id})
				case 3:
					do(fd, a, nrXeGemMmapOffset, &xeGemMmapOffset{Handle: id})
				case 4:
					do(fd, a, nrXeVMCreate, &xeVMCreate{})
				case 5:
					do(fd, a, nrXeVMDestroy, &xeIDPad{ID: id})
				}
			}
		}()
	}
	wg.Wait()
	if !reflect.DeepEqual(fd.buffers, d.buffers) {
		t.Errorf("buffers: proxy has %v, driver has %v", fd.buffers, d.buffers)
	}
	if len(fd.vms) != len(d.vms) {
		t.Errorf("VMs: proxy has %d, driver has %d", len(fd.vms), len(d.vms))
	}
	for off, b := range fd.file.offsets {
		if size := d.buffers[uint32(off>>40)]; !b.closed && b.size != size {
			t.Errorf("buffer %d: proxy says %d bytes, driver %d", off>>40, b.size, size)
		}
	}
}

// bound returns a file with a VM, a queue and one page of the application's
// memory mapped on the GPU.
func bound(t *testing.T) (*renderFD, *fakeDriver, *fakeApp, uint32) {
	fd, d, a := newFake(t)
	vm := xeVMCreate{}
	if err := do(fd, a, nrXeVMCreate, &vm); err != nil {
		t.Fatal(err)
	}
	if err := do(fd, a, nrXeExecQueueCreate, &xeExecQueueCreate{Width: 1, NumPlacements: 1, VMID: vm.VMID, Instances: appStart}); err != nil {
		t.Fatal(err)
	}
	if err := do(fd, a, nrXeVMBind, bindUserptr(vm.VMID)); err != nil {
		t.Fatal(err)
	}
	return fd, d, a, vm.VMID
}

func bindUserptr(vm uint32) *xeVMBind {
	return &xeVMBind{VMID: vm, NumBinds: 1, Bind: xeVMBindOp{Op: bindOpMapUserptr, ObjOffset: 0x4000, Range: hostarch.PageSize, Addr: 0x100000}}
}

// On close, the GPU must have let go of the application's memory before the
// sentry gives it back.
func TestReleaseOrder(t *testing.T) {
	fd, d, a, _ := bound(t)
	destroyed := false
	d.before = func(cmd uintptr) unix.Errno {
		if cmd == cmdW[xeIDPad](nrXeVMDestroy) {
			destroyed = true
			if len(d.queues) != 0 {
				t.Error("VM destroyed before its queue")
			}
			if !taken(t, a.pins[0]) {
				t.Error("memory freed while the VM exists")
			}
		}
		return 0
	}
	fd.Release(nil)
	if !destroyed || len(d.vms) != 0 {
		t.Error("the VM outlived the file")
	}
	if taken(t, a.pins[0]) {
		t.Error("memory not freed after the VM was gone")
	}
}

// If the VM stays, so must the addresses it may look up.
func TestReleaseWhenDestroyFails(t *testing.T) {
	fd, d, a, _ := bound(t)
	d.before = func(cmd uintptr) unix.Errno {
		if cmd == cmdW[xeIDPad](nrXeVMDestroy) {
			return unix.EBUSY
		}
		return 0
	}
	fd.Release(nil)
	if !taken(t, a.pins[0]) {
		t.Error("addresses can be reused although the VM still exists")
	}
}

// The driver may keep part of a bind that failed.
func TestFailedBind(t *testing.T) {
	fd, d, a, vm := bound(t)
	d.before = func(cmd uintptr) unix.Errno { return unix.ENOMEM }
	if err := do(fd, a, nrXeVMBind, bindUserptr(vm)); err == nil {
		t.Fatal("bind succeeded")
	}
	if !taken(t, a.pins[1]) {
		t.Error("addresses can be reused after a bind that the driver saw")
	}
	calls := d.calls
	if err := do(fd, a, nrXeVMBind, bindUserptr(vm+7)); err == nil {
		t.Fatal("bind to an unknown VM succeeded")
	}
	if d.calls != calls {
		t.Error("the driver was asked about an unknown VM")
	}
	if taken(t, a.pins[2]) {
		t.Error("addresses lost although the driver never saw them")
	}
}

// The driver takes the value of some queue properties as a pointer.
func TestQueueProperties(t *testing.T) {
	fd, d, a, vm := bound(t)
	try := func(exts ...xeSetPropertyExt) error {
		const start, size = 0x2000, 0x30
		for i := range exts {
			if i+1 < len(exts) && exts[i].Next == 0 {
				exts[i].Next = uint64(start + size*(i+1))
			}
			a.CopyOutBytes(hostarch.Addr(start+size*i), bytesOf(&exts[i]))
		}
		return do(fd, a, nrXeExecQueueCreate, &xeExecQueueCreate{Extensions: start, Width: 1, NumPlacements: 1, VMID: vm, Instances: appStart})
	}
	if err := try(xeSetPropertyExt{Property: queuePriority}, xeSetPropertyExt{Property: queueTimeslice, Value: 1000}); err != nil {
		t.Errorf("priority and time slice: %v", err)
	}
	calls := d.calls
	for p := uint32(2); p < 64; p++ {
		if try(xeSetPropertyExt{Property: p, Value: 0x3000}) == nil {
			t.Errorf("property %d accepted", p)
		}
		if try(xeSetPropertyExt{}, xeSetPropertyExt{Property: p, Value: 0x3000}) == nil {
			t.Errorf("property %d accepted as the second", p)
		}
	}
	if try(xeSetPropertyExt{Name: 1}) == nil {
		t.Error("unknown extension accepted")
	}
	if try(xeSetPropertyExt{Reserved: [2]uint64{0, 1}}) == nil {
		t.Error("reserved field accepted")
	}
	if try(xeSetPropertyExt{Next: 0x2000}) == nil {
		t.Error("endless chain accepted")
	}
	if d.calls != calls {
		t.Error("the driver saw a refused queue")
	}
}

// Only the thirteen commands exist.
func TestUnknownCommands(t *testing.T) {
	if len(handlers) != 13 {
		t.Errorf("%d commands, want 13", len(handlers))
	}
	for _, nr := range []uint32{0x2d /* PRIME_HANDLE_TO_FD */, 0x2e, 0x0a /* FLINK */, 0x0b, 0xbf /* SYNCOBJ_CREATE */, 0x4b /* OBSERVATION */, 0x4c /* MADVISE */} {
		if handlers[nr] != nil {
			t.Errorf("command %#x exists", nr)
		}
	}
}

// fill sets the fields of a parameter struct to values that are often valid,
// so that many commands get past the first checks.
func fill(v reflect.Value, name string, r *rand.Rand) {
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Field(i).CanSet() {
				fill(v.Field(i), v.Type().Field(i).Name, r)
			}
		}
	case reflect.Array:
		if r.Intn(200) == 0 {
			fill(v.Index(0), name, r)
		}
	case reflect.Int32, reflect.Int64:
		v.SetInt(int64(r.Intn(4)))
	default:
		x := uint64(r.Intn(4))
		switch r.Intn(12) {
		case 0:
			x = r.Uint64()
		case 1, 2:
			x = uint64(appStart + r.Intn(appEnd))
		case 3, 4, 5:
			x = uint64(r.Intn(16)) * hostarch.PageSize
		}
		if (name == "Extensions" || name == "Next") && r.Intn(4) != 0 {
			x = 0
		}
		v.SetUint(x & (1<<uint(v.Type().Bits()) - 1))
	}
}

func random[T any](fd *renderFD, a application, nr uint32, r *rand.Rand) error {
	p := new(T)
	fill(reflect.ValueOf(p).Elem(), "", r)
	if q, ok := any(p).(*xeDeviceQuery); ok && q.Query == queryEngineCycles {
		q.Query = 0 // needs a real task's clock
	}
	return doAt(fd, a, nr, hostarch.Addr(appStart+8*r.Intn(64)), p)
}

const randomCommands = 200000 // a tenth of it with -short

// Random commands with random memory behind their pointers: none may crash the
// sentry, and fakeDriver checks what gets through.
func TestRandomCommands(t *testing.T) {
	fd, d, a := newFake(t)
	r := rand.New(rand.NewSource(1))
	done := map[uint32]int{}
	n := randomCommands
	if testing.Short() {
		n /= 10
	}
	for i := range n {
		if i%16 == 0 { // new things for pointers to point at
			for range 8 {
				var e xeSetPropertyExt
				var s xeSync
				var b xeVMBindOp
				fill(reflect.ValueOf(&e).Elem(), "", r)
				fill(reflect.ValueOf(&s).Elem(), "", r)
				fill(reflect.ValueOf(&b).Elem(), "", r)
				off := hostarch.Addr(appStart + 8*r.Intn((appEnd-appStart-256)/8))
				a.CopyOutBytes(off, [][]byte{bytesOf(&e), bytesOf(&s), bytesOf(&b)}[r.Intn(3)])
			}
		}
		var nr uint32
		var err error
		switch r.Intn(12) {
		case 0:
			nr, err = nrVersion, random[drmVersion](fd, a, nrVersion, r)
		case 1:
			nr, err = nrGemClose, random[drmGemClose](fd, a, nrGemClose, r)
		case 2:
			nr, err = nrXeDeviceQuery, random[xeDeviceQuery](fd, a, nrXeDeviceQuery, r)
		case 3:
			nr, err = nrXeGemCreate, random[xeGemCreate](fd, a, nrXeGemCreate, r)
		case 4:
			nr, err = nrXeGemMmapOffset, random[xeGemMmapOffset](fd, a, nrXeGemMmapOffset, r)
		case 5:
			nr, err = nrXeVMCreate, random[xeVMCreate](fd, a, nrXeVMCreate, r)
		case 6:
			nr, err = nrXeVMDestroy, random[xeIDPad](fd, a, nrXeVMDestroy, r)
		case 7, 8:
			nr, err = nrXeVMBind, random[xeVMBind](fd, a, nrXeVMBind, r)
		case 9:
			nr, err = nrXeExecQueueCreate, random[xeExecQueueCreate](fd, a, nrXeExecQueueCreate, r)
		case 10:
			nr, err = nrXeExecQueueDestroy, random[xeIDPad](fd, a, nrXeExecQueueDestroy, r)
		case 11:
			nr, err = nrXeExec, random[xeExec](fd, a, nrXeExec, r)
		}
		if err == nil {
			done[nr]++
		}
	}
	for nr := range handlers {
		if done[nr] < 5 && nr != nrXeWaitUserFence && nr != nrXeExecQueueGetProp {
			t.Errorf("command %#x succeeded only %d times: the test is not reaching it", nr, done[nr])
		}
	}
	t.Logf("%d calls reached the driver; successes by command: %v", d.calls, done)
	fd.Release(nil)
	if len(d.vms) != 0 || len(d.queues) != 0 {
		t.Errorf("left after closing: %d VMs, %d queues", len(d.vms), len(d.queues))
	}
}
