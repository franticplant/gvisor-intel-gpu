# How it works

## The path of a command

1. The program calls `ioctl` on `/dev/dri/renderD128`. gVisor's Sentry handles it, not Linux.
2. `xeproxy` looks the command up by number. Thirteen exist; the rest return `EINVAL`.
3. It copies the parameters, and every array they point to, into the Sentry's memory. Later changes by
   the program have no effect on what was checked.
4. It checks each field. Extensions, reserved fields and unknown flags are refused.
5. Pointers are replaced by the address of the copy, and program memory by a second mapping of it.
6. The Sentry sends the command to Linux, and records what was created.

| Command | Checks and changes |
|---|---|
| `VERSION`, `XE_DEVICE_QUERY` | Sizes limited. One capability is hidden, and clocks are converted |
| `XE_GEM_CREATE`, `XE_GEM_MMAP_OFFSET`, `GEM_CLOSE` | Known buffers only; sizes recorded |
| `XE_VM_CREATE`, `XE_VM_DESTROY`, `XE_VM_BIND` | Known VMs only; memory held while the GPU uses it |
| `XE_EXEC_QUEUE_CREATE`, `_DESTROY`, `_GET_PROPERTY` | Two plain-number settings, and one that can be read |
| `XE_EXEC` | Batch addresses and fences copied |
| `XE_WAIT_USER_FENCE` | Waits in slices of 50 ms, so that signals still arrive |

## Program memory on the GPU

`XE_VM_BIND` can map ordinary program memory on the GPU. The driver looks the address up in the process
that calls it, which is the Sentry. So the Sentry pins the program's pages, maps them a second time in
one piece, and passes that address.

The driver may look at the address again at any time while the mapping exists. If the Sentry reused it
for something else, the GPU would get that. Hence:

- Memory is freed only after the driver has dropped every GPU range that used it.
- Closing the device destroys queues, then VMs, and only then frees memory.
- After a failed bind the driver may have kept a part. Those addresses are blocked for good.

## Fences of a bind

The driver writes a number to memory when a bind has finished, possibly after the program has quit. It
gets a word that belongs to the Sentry and is never unmapped. A goroutine passes the value on.

## One lock

`objMu` is held from before the driver is asked until the answer is recorded. Without it, two commands
could be recorded in another order than they ran. A buffer would then have the wrong size on record, or
a VM's memory would be freed early.

## Changes to gVisor's files

The patch adds the `--xeproxy` flag, registers the device, merges the filter in
`seccomp_filters.go` when the flag is on, and lets the device through the process that opens files. It
changes nothing while the flag is off.
