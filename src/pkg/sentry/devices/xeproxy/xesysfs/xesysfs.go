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

// Package xesysfs copies the few sysfs files that Intel's GPU libraries read
// to find and size a GPU. Only the devices given to the container are copied.
package xesysfs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Path is where the snapshot is kept in the sandbox's chroot.
const Path = "/xe_sysfs.json"

// Snapshot holds paths relative to /sys.
type Snapshot struct {
	Files map[string]string
	Links map[string]string
}

var bdf = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)

// Collect reads the files of the given render nodes from the sysfs at root.
func Collect(root string, minors []uint32) (*Snapshot, error) {
	s := &Snapshot{Files: map[string]string{}, Links: map[string]string{}}
	for _, minor := range minors {
		char := fmt.Sprintf("dev/char/226:%d", minor)
		node, err := os.Readlink(filepath.Join(root, char)) // ../../devices/pci.../<bdf>/drm/renderDN
		if err != nil {
			return nil, err
		}
		node = strings.TrimPrefix(node, "../../")
		render := filepath.Base(node)
		pci := filepath.Dir(filepath.Dir(node))
		name := filepath.Base(pci)
		if !strings.HasPrefix(pci, "devices/pci") || strings.Contains(pci, "..") || !bdf.MatchString(name) {
			return nil, fmt.Errorf("unexpected location of render node %d: %q", minor, node)
		}
		up := strings.Repeat("../", strings.Count(pci, "/")+1)
		s.Links[char] = "../../" + node
		s.Links["class/drm/"+render] = "../../" + node
		s.Links["bus/pci/devices/"+name] = "../../../" + pci
		s.Links[pci+"/subsystem"] = up + "bus/pci"
		s.Links[node+"/device"] = "../../../" + name
		s.Links[node+"/subsystem"] = up + "../../class/drm"
		for _, f := range []string{"vendor", "device", "subsystem_vendor", "subsystem_device", "class", "revision", "uevent", "numa_node",
			"current_link_speed", "current_link_width", "max_link_speed", "max_link_width"} {
			s.file(root, pci+"/"+f)
		}
		s.file(root, node+"/dev")
		s.file(root, node+"/uevent")
		// Libraries reach the frequency files through the card's directory.
		cards, _ := filepath.Glob(filepath.Join(root, pci, "drm/card[0-9]*"))
		for _, c := range cards {
			s.Links[pci+"/drm/"+filepath.Base(c)+"/device"] = "../../../" + name
		}
		tiles, _ := filepath.Glob(filepath.Join(root, pci, "tile[0-9]*"))
		for _, t := range tiles {
			filepath.WalkDir(t, func(p string, d os.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.IsDir() && (d.Name() == "power" || d.Name() == "engines") {
					return filepath.SkipDir
				}
				if rel, err := filepath.Rel(root, p); err == nil && d.Type().IsRegular() {
					s.file(root, rel)
				}
				return nil
			})
		}
	}
	return s, nil
}

// file adds a file if it is readable; not every GPU has all of them.
func (s *Snapshot) file(root, rel string) {
	if fi, err := os.Lstat(filepath.Join(root, rel)); err != nil || !fi.Mode().IsRegular() || fi.Mode()&0444 == 0 {
		return
	}
	if b, err := os.ReadFile(filepath.Join(root, rel)); err == nil && len(b) <= 4096 {
		s.Files[rel] = string(b)
	}
}

// Save writes s to path.
func (s *Snapshot) Save(path string) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0444)
}

// Load reads a snapshot written by Save.
func Load(path string) (*Snapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := &Snapshot{}
	return s, json.Unmarshal(b, s)
}
