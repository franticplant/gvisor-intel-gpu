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

// Package xeproxy lets sandboxed applications use Intel GPUs driven by the
// Linux xe driver, by forwarding a checked subset of the DRM render-node uAPI
// (include/uapi/drm/{drm,xe_drm}.h) to the host.
package xeproxy

// DRMMajor is the character device major number of DRM devices; render nodes
// use minors from RenderMinorBase to RenderMinorEnd-1.
const (
	DRMMajor        = 226
	RenderMinorBase = 128
	RenderMinorEnd  = 192
)

// ioctl numbers (the NR field). Driver commands start at 0x40.
const (
	nrVersion  = 0x00
	nrGemClose = 0x09

	nrXeDeviceQuery      = 0x40
	nrXeGemCreate        = 0x41
	nrXeGemMmapOffset    = 0x42
	nrXeVMCreate         = 0x43
	nrXeVMDestroy        = 0x44
	nrXeVMBind           = 0x45
	nrXeExecQueueCreate  = 0x46
	nrXeExecQueueDestroy = 0x47
	nrXeExecQueueGetProp = 0x48
	nrXeExec             = 0x49
	nrXeWaitUserFence    = 0x4a
)

type drmVersion struct {
	Major, Minor, Patch int32
	_                   int32
	NameLen, Name       uint64
	DateLen, Date       uint64
	DescLen, Desc       uint64
}
type drmGemClose struct{ Handle, Pad uint32 }

type xeDeviceQuery struct {
	Extensions  uint64
	Query, Size uint32
	Data        uint64
	Reserved    [2]uint64
}
type xeGemCreate struct {
	Extensions, Size               uint64
	Placement, Flags, VMID, Handle uint32
	CPUCaching                     uint16
	Pad                            [3]uint16
	Reserved                       [2]uint64
}
type xeGemMmapOffset struct {
	Extensions    uint64
	Handle, Flags uint32
	Offset        uint64
	Reserved      [2]uint64
}
type xeVMCreate struct {
	Extensions  uint64
	Flags, VMID uint32
	Reserved    [2]uint64
}
type xeIDPad struct {
	ID, Pad  uint32
	Reserved [2]uint64
}
type xeVMBindOp struct {
	Extensions     uint64
	Obj            uint32
	PatIndex, Pad  uint16
	ObjOffset      uint64 // or userptr
	Range, Addr    uint64
	Op, Flags      uint32
	Prefetch, Pad2 uint32
	Reserved       [3]uint64
}
type xeVMBind struct {
	Extensions                       uint64
	VMID, ExecQueueID, Pad, NumBinds uint32
	Bind                             xeVMBindOp // or vector_of_binds in the first 8 bytes
	Pad2, NumSyncs                   uint32
	Syncs                            uint64
	Reserved                         [2]uint64
}
type xeSync struct {
	Extensions  uint64
	Type, Flags uint32
	Addr        uint64 // or handle
	Timeline    uint64
	Reserved    [2]uint64
}
type xeExecQueueCreate struct {
	Extensions           uint64
	Width, NumPlacements uint16
	VMID, Flags          uint32
	ExecQueueID          uint32
	Instances            uint64
	Reserved             [2]uint64
}
type xeSetPropertyExt struct {
	Next           uint64
	Name, Pad      uint32
	Property, Pad2 uint32
	Value          uint64
	Reserved       [2]uint64
}
type xeProperty struct {
	Extensions            uint64
	ExecQueueID, Property uint32
	Value                 uint64
	Reserved              [2]uint64
}
type xeExec struct {
	Extensions            uint64
	ExecQueueID, NumSyncs uint32
	Syncs, Address        uint64
	NumBatchBuffer        uint16
	Pad                   [3]uint16
	Reserved              [2]uint64
}
type xeWaitUserFence struct {
	Extensions, Addr  uint64
	Op, Flags         uint16
	Pad               uint32
	Value, Mask       uint64
	Timeout           int64
	ExecQueueID, Pad2 uint32
	Reserved          [2]uint64
}

const (
	bindOpMap        = 0
	bindOpUnmap      = 1
	bindOpMapUserptr = 2
	bindOpPrefetch   = 4

	bindFlagReadonly = 1 << 0
	// Read-only, immediate, null, dumpable.
	bindFlagsAllowed = 0xf

	syncUserFence = 2

	queuePriority  = 0
	queueTimeslice = 1
	queueGetBan    = 0

	maxSyncs     = 1024
	maxBinds     = 1 << 16
	maxQuery     = 1 << 20
	maxExts      = 16
	maxInstances = 256
)

const (
	queryLast              = 7 // firmware versions
	queryConfig            = 2
	queryEngineCycles      = 6
	configHasCPUAddrMirror = 1 << 2

	waitAbsTime = 1 << 0
)
