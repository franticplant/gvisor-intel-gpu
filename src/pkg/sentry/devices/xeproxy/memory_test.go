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

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

const pg = hostarch.PageSize

func newTestFile(t *testing.T, pages int64) *boFile {
	fd, err := unix.MemfdCreate("bo", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Ftruncate(fd, pages*pg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return &boFile{hostFD: int32(fd), offsets: make(map[uint64]*boMap)}
}

func (f *boFile) try(start, end uint64) error {
	_, err := f.MapInternal(memmap.FileRange{Start: start, End: end}, hostarch.ReadWrite)
	return err
}

// A buffer's size must never be believed beyond what the sentry has mapped.
func TestSizeChangeWhileMapped(t *testing.T) {
	f := newTestFile(t, 64)
	if err := f.add(0, pg); err != nil {
		t.Fatal(err)
	}
	if err := f.try(0, pg); err != nil {
		t.Fatal(err)
	}
	if err := f.add(0, 32*pg); err == nil {
		t.Error("a mapped buffer changed its size")
	}
	if err := f.try(pg, 2*pg); err == nil {
		t.Error("got memory beyond the mapping")
	}
	f.offsets[0].size = 32 * pg
	if err := f.try(pg, 2*pg); err == nil {
		t.Error("got memory beyond the mapping despite a wrong size")
	}
}

// References taken before the buffer was known must not make its count too low.
func TestStrayReference(t *testing.T) {
	f := newTestFile(t, 4)
	fr := memmap.FileRange{Start: 0, End: pg}
	f.IncRef(fr, 0) // unknown buffer
	f.add(0, pg)
	f.IncRef(fr, 0)
	if err := f.try(0, pg); err != nil {
		t.Fatal(err)
	}
	f.remove(0)
	f.DecRef(fr)
	if b := f.offsets[0]; b == nil || b.internal == 0 {
		t.Error("mapping freed while a reference is left")
	}
}

func TestReap(t *testing.T) {
	f := newTestFile(t, 4)
	fr := memmap.FileRange{Start: 0, End: pg}
	f.add(0, pg)
	f.IncRef(fr, 0)
	f.IncRef(fr, 0) // keep the file open
	f.try(0, pg)
	f.remove(0)
	f.offsets[0].refs--
	f.DecRef(fr)
	if len(f.offsets) != 0 {
		t.Error("closed and unused buffer still mapped")
	}
}

func TestStaleOverlap(t *testing.T) {
	f := newTestFile(t, 64)
	f.add(0, 8*pg)
	f.IncRef(memmap.FileRange{Start: 0, End: pg}, 0)
	f.remove(0)
	if err := f.add(2*pg, pg); err != nil {
		t.Fatal(err)
	}
	if off, _ := f.findLocked(memmap.FileRange{Start: 2 * pg, End: 3 * pg}); off != 2*pg || len(f.offsets) != 1 || !f.keep {
		t.Errorf("stale buffer still there: %v", f.offsets)
	}
}

func TestUnbind(t *testing.T) {
	a, b := &pinned{refs: 1}, &pinned{refs: 1}
	us := []userptr{{0, 100, a}, {100, 200, b}}
	us, free := unbind(us, 40, 60) // splits a
	if len(us) != 3 || len(free) != 0 || a.refs != 2 {
		t.Fatalf("split: %v %v refs %d", us, free, a.refs)
	}
	us, free = unbind(us, 0, 150)
	if len(us) != 1 || us[0].start != 150 || len(free) != 1 || free[0] != a || b.refs != 1 {
		t.Fatalf("replace: %v %v", us, free)
	}
	if free = unref(us); len(free) != 1 || free[0] != b {
		t.Fatalf("all: %v", free)
	}
}
