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

package specutils

import (
	"os"
	"strconv"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/runsc/config"
)

// XeDevicePrefix is the path prefix of DRM render nodes.
const XeDevicePrefix = "/dev/dri/renderD"

// XeMinors returns the minors of the render nodes in the spec.
func XeMinors(spec *specs.Spec) []uint32 {
	var out []uint32
	if spec.Linux != nil {
		for _, dev := range spec.Linux.Devices {
			if strings.HasPrefix(dev.Path, XeDevicePrefix) {
				out = append(out, uint32(dev.Minor))
			}
		}
	}
	return out
}

// XeProxyEnabled returns true if the container gets Intel GPUs through xeproxy.
func XeProxyEnabled(spec *specs.Spec, conf *config.Config) bool {
	return conf.XeProxy && len(XeMinors(spec)) > 0
}

// xeMountsToDevices turns bind mounts of render nodes into devices. Rootless
// container engines cannot make device nodes, so they mount the host's.
func xeMountsToDevices(spec *specs.Spec, conf *config.Config) {
	if conf == nil || !conf.XeProxy {
		return
	}
	kept := spec.Mounts[:0]
	for _, m := range spec.Mounts {
		num, ok := strings.CutPrefix(m.Destination, XeDevicePrefix)
		minor, err := strconv.ParseUint(num, 10, 8)
		if !ok || err != nil || m.Source != m.Destination {
			kept = append(kept, m)
			continue
		}
		if spec.Linux == nil {
			spec.Linux = &specs.Linux{}
		}
		mode := os.FileMode(0666)
		spec.Linux.Devices = append(spec.Linux.Devices, specs.LinuxDevice{Path: m.Destination, Type: "c", Major: 226, Minor: int64(minor), FileMode: &mode})
	}
	spec.Mounts = kept
}
