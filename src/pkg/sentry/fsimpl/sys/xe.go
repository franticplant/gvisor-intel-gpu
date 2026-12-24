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

package sys

import (
	"fmt"
	"path"
	"strings"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/rdma"
	"gvisor.dev/gvisor/pkg/sentry/devices/xeproxy/xesysfs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

// newXeSysfs builds the tree of a snapshot and returns its top directories'
// entries by path.
func (fs *filesystem) newXeSysfs(ctx context.Context, creds *auth.Credentials, snap *xesysfs.Snapshot) (map[string]map[string]kernfs.Inode, error) {
	root := newRDMADirTree()
	for p, data := range snap.Files {
		if err := checkXePath(p); err != nil {
			return nil, err
		}
		root.get(path.Dir(p)).files[path.Base(p)] = data
	}
	for p, target := range snap.Links {
		if err := checkXePath(p); err != nil {
			return nil, err
		}
		root.get(path.Dir(p)).symlinks[path.Base(p)] = target
	}
	out := map[string]map[string]kernfs.Inode{}
	for _, dir := range []string{"devices", "class/drm", "bus/pci/devices", "dev/char"} {
		t := root.get(dir)
		out[dir] = fs.symlinkFarm(ctx, creds, t.symlinks)
		for name, sub := range t.children {
			out[dir][name] = fs.buildRDMADir(ctx, creds, sub)
		}
	}
	return out, nil
}

func checkXePath(p string) error {
	for _, part := range strings.Split(p, "/") {
		if !rdma.SafeName(part) {
			return fmt.Errorf("sysfs path %q contains unsafe component %q", p, part)
		}
	}
	return nil
}
