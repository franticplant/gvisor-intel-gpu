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
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/gohacks"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sync"
)

// waitSlice bounds how long the sentry blocks in the host at a time, and so
// how late a waiting task notices a signal.
const waitSlice = 50 * time.Millisecond

// fenceSlot is a sentry-owned word that the driver writes when a bind has
// completed. The driver does so in the address space of the process that asked,
// at any later time, even after the device was closed. So the word can neither
// be application memory, which the application could free early, nor ever be
// unmapped; and it is only reused once the driver has written it.
type fenceSlot struct {
	addr  uintptr
	value uint64
}

func (s *fenceSlot) hostAddr() uint64 { return uint64(s.addr) }
func (s *fenceSlot) signaled() bool   { return loadUint64(s.addr) == s.value }

var slots struct {
	mu      sync.Mutex
	free    []uintptr
	orphans []fenceSlot // not yet written when their device was closed
	pages   int
}

const maxSlotPages = 4096

func getSlot(value uint64) (fenceSlot, error) {
	slots.mu.Lock()
	defer slots.mu.Unlock()
	kept := slots.orphans[:0]
	for _, s := range slots.orphans {
		if s.signaled() {
			slots.free = append(slots.free, s.addr)
		} else {
			kept = append(kept, s)
		}
	}
	slots.orphans = kept
	if len(slots.free) == 0 {
		if slots.pages == maxSlotPages {
			return fenceSlot{}, linuxerr.ENOMEM
		}
		page, err := anonPage()
		if err != nil {
			return fenceSlot{}, err
		}
		slots.pages++
		for off := uintptr(0); off < hostarch.PageSize; off += 8 {
			slots.free = append(slots.free, page+off)
		}
	}
	s := fenceSlot{slots.free[len(slots.free)-1], value}
	slots.free = slots.free[:len(slots.free)-1]
	storeUint64(s.addr, ^value)
	return s, nil
}

func (s fenceSlot) put(written bool) {
	slots.mu.Lock()
	defer slots.mu.Unlock()
	if written {
		slots.free = append(slots.free, s.addr)
	} else {
		slots.orphans = append(slots.orphans, s)
	}
}

// word is an aligned 8-byte word of application memory, held by reference.
type word struct {
	prs  []mm.PinnedRange
	addr uintptr // in the sentry; valid while prs is pinned
}

func (t task) pinWord(addr uint64, at hostarch.AccessType) (word, error) {
	if addr%8 != 0 {
		return word{}, linuxerr.EINVAL
	}
	ar, ok := t.MemoryManager().CheckIORange(hostarch.Addr(addr).RoundDown(), hostarch.PageSize)
	if !ok {
		return word{}, linuxerr.EFAULT
	}
	prs, err := t.MemoryManager().Pin(t.Task, ar, at, false /* ignorePermissions */)
	if err == nil && len(prs) != 1 {
		err = linuxerr.EFAULT
	}
	if err != nil {
		mm.Unpin(prs)
		return word{}, err
	}
	bs, err := prs[0].File.MapInternal(prs[0].FileRange(), at)
	if err == nil && bs.NumBlocks() != 1 {
		err = linuxerr.EFAULT
	}
	if err != nil {
		mm.Unpin(prs)
		return word{}, err
	}
	return word{prs, bs.Head().Addr() + uintptr(hostarch.Addr(addr).PageOffset())}, nil
}

func (w word) unpin() { mm.Unpin(w.prs) }

// same reports whether both are the same word of the same file.
func (w word) same(o word) bool { return w.addr == o.addr }

// bindFence relays the completion of a bind to the application's fence.
type bindFence struct {
	slot fenceSlot
	dst  word
	done chan struct{} // closed once dst has been written
}

func newBindFence(app application, addr, value uint64) (*bindFence, error) {
	dst, err := app.pinWord(addr, hostarch.ReadWrite)
	if err != nil {
		return nil, err
	}
	slot, err := getSlot(value)
	if err != nil {
		dst.unpin()
		return nil, err
	}
	return &bindFence{slot: slot, dst: dst, done: make(chan struct{})}, nil
}

// cancel drops a fence whose bind failed. The driver may have taken it before
// failing, so the slot stays reserved unless it was written.
func (f *bindFence) cancel() {
	f.dst.unpin()
	f.slot.put(f.slot.signaled())
}

func (fd *renderFD) addFences(fences []*bindFence) {
	if len(fences) == 0 {
		return
	}
	fd.mu.Lock()
	defer fd.mu.Unlock()
	fd.fences = append(fd.fences, fences...)
	if !fd.relaying {
		fd.relaying = true
		fd.relay.Add(1)
		go fd.relayFences()
	}
}

// relayFences runs while binds are outstanding.
func (fd *renderFD) relayFences() {
	defer fd.relay.Done()
	for {
		fd.mu.Lock()
		kept := fd.fences[:0]
		for _, f := range fd.fences {
			if f.slot.signaled() {
				// Device memory may fault, so do not write it directly.
				safeStoreUint64(f.dst.addr, f.slot.value)
				close(f.done)
				f.dst.unpin()
				f.slot.put(true)
			} else {
				kept = append(kept, f)
			}
		}
		clear(fd.fences[len(kept):])
		fd.fences = kept
		if len(kept) == 0 || fd.closed {
			for _, f := range kept {
				close(f.done)
				f.cancel()
			}
			fd.fences = nil
			fd.relaying = false
			fd.mu.Unlock()
			return
		}
		next := kept[0].slot
		fd.mu.Unlock()
		w := xeWaitUserFence{Addr: next.hostAddr(), Value: next.value, Mask: ^uint64(0), Timeout: int64(10 * time.Millisecond)}
		if _, err := hostIoctl(fd.hostFD, cmdRW[xeWaitUserFence](nrXeWaitUserFence), &w); err != nil && err != unix.ETIME {
			time.Sleep(time.Millisecond)
		}
	}
}

func waitUserFence(c *call) (uintptr, error) {
	p, err := in[xeWaitUserFence](c)
	if err != nil {
		return 0, err
	}
	if p.Extensions != 0 || p.Reserved != [2]uint64{} {
		return 0, linuxerr.EINVAL
	}
	w, err := c.app.pinWord(p.Addr, hostarch.Read)
	if err != nil {
		return 0, err
	}
	defer w.unpin()

	h := *p
	h.Addr = uint64(w.addr)
	h.Flags &^= waitAbsTime
	forever := p.Timeout < 0 && p.Flags&waitAbsTime == 0
	deadline := gohacks.Nanotime()
	if p.Flags&waitAbsTime != 0 {
		deadline = addClamped(p.Timeout, c.monoOffset())
	} else {
		deadline = addClamped(deadline, p.Timeout)
	}
	for {
		left := time.Duration(max(deadline-gohacks.Nanotime(), 0))
		if forever {
			left = waitSlice
		}
		// A pending bind fence on this word is written by relayFences, which
		// the driver's own waiters do not notice.
		var done chan struct{}
		c.fd.mu.Lock()
		for _, f := range c.fd.fences {
			if f.dst.same(w) {
				done = f.done
				break
			}
		}
		c.fd.mu.Unlock()
		h.Timeout = int64(min(left, waitSlice))
		if done != nil {
			h.Timeout = 0
		}
		n, err := hostIoctl(c.fd.hostFD, cmdRW[xeWaitUserFence](nrXeWaitUserFence), &h)
		if err != unix.ETIME {
			if err != nil {
				return n, err
			}
			if p.Flags&waitAbsTime == 0 && !forever {
				p.Timeout = max(deadline-gohacks.Nanotime(), 0)
			}
			return n, copyOut(c.app, c.addr, c.size, p)
		}
		if !forever && gohacks.Nanotime() >= deadline {
			return n, err
		}
		if done != nil {
			if _, err := c.t.BlockWithTimeout(done, true, min(left, waitSlice)); err != nil && !linuxerr.Equals(linuxerr.ETIMEDOUT, err) {
				return 0, c.interrupted(p, deadline, forever)
			}
		} else if c.t.Interrupted() {
			return 0, c.interrupted(p, deadline, forever)
		}
	}
}

// interrupted prepares for restarting the ioctl with the remaining timeout.
func (c *call) interrupted(p *xeWaitUserFence, deadline int64, forever bool) error {
	if p.Flags&waitAbsTime == 0 && !forever {
		p.Timeout = max(deadline-gohacks.Nanotime(), 0)
		if err := copyOut(c.app, c.addr, c.size, p); err != nil {
			return err
		}
	}
	return linuxerr.ERESTARTSYS
}

func addClamped(a, b int64) int64 {
	if s := a + b; b < 0 || s >= a {
		return s
	}
	return 1<<63 - 1
}
