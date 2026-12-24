# Hardening reference

Every restriction, why it exists, and what shows that it holds. "Test" names a Go test in
`src/pkg/sentry/devices/xeproxy`; "bug" means that `scripts/check-bugs` also removes the restriction and
expects that test to fail. "Code" means no test attacks it.

## Which commands exist

| Restriction | Why | Shown by |
|---|---|---|
| 13 commands, looked up by number | What is not forwarded cannot be attacked | `TestUnknownCommands` |
| Only a render node whose driver is `xe` opens | Other drivers give the same numbers other meanings | Code |
| No buffer sharing (PRIME, FLINK) and no syncobjs | Handles from elsewhere would escape the bookkeeping | `TestUnknownCommands` |
| No performance counters | They show other users' work | Code |

## What a command may contain

| Restriction | Why | Shown by |
|---|---|---|
| Parameters and arrays are copied before checking | The program could change them after the check | Code |
| No application pointer reaches the driver | The driver would follow it in the Sentry's memory | `TestRandomCommands` |
| Reserved fields and unknown extensions refused | Newer kernels may give them a meaning | `TestQueueProperties` for queues, others code |
| Queue settings: priority and time slice only | The driver treats some others as pointers | `TestQueueProperties`, bug |
| Bind flags: read-only, immediate, null, dumpable | Another would mirror the Sentry's address space to the GPU | `TestRandomCommands` |
| Syncs are user fences only | Syncobjs do not exist here | Code |
| Limits: 1,024 syncs, 65,536 binds, 1 MiB per query, 16 extensions, 256 placements or batches | Bounds what the Sentry allocates per command | Endless extension chains tested, others code |
| Struct layouts match the kernel's | A shifted field would be checked as another | `TestCommands`, `scripts/check-abi` |

## Memory

| Restriction | Why | Shown by |
|---|---|---|
| One lock covers a command and its record | Racing commands would leave a wrong size or VM on record | `TestRacingCommands`, bug |
| Closing destroys queues, then VMs, then frees memory | The GPU could still use it | `TestReleaseOrder`, bug |
| If a VM cannot be destroyed, its addresses are blocked | The driver may look them up again | `TestReleaseWhenDestroyFails`, bug |
| After a failed bind, the addresses are blocked | The driver may have kept a part | `TestFailedBind`, bug |
| Access to a buffer stops at what is really mapped | A wrong size would expose the Sentry's memory | `TestSizeChangeWhileMapped`, bug |
| If references are in doubt, mappings stay until close | Freeing early would leave a stale mapping | `TestStrayReference`, bug |
| Fences of a bind go to a word that is never unmapped | The driver may write after the program has quit | Code |

## The Sentry's system call filter

Added only with `--xeproxy`, on top of gVisor's own (`seccomp_filters.go`):

| Call | Allowed |
|---|---|
| `ioctl` | The 13 numbers, compared in full, so the struct size counts too |
| `mmap` | Shared read-write mappings of a file; inaccessible private ones at a fixed address |
| `mremap` | Only duplicating a mapping to a fixed address |
| `munmap` | Any |

Nothing here is executable. The filter cannot tell which file an `ioctl` is for, or read the parameters.

## `/sys`

The sandbox gets a copy of selected files of the given card, taken at start: identity, link speed and the
files under its tiles, without `power` and `engines`. Files over 4 KiB and unreadable ones are skipped, and
path components are checked before the tree is built. The host's `/sys` is not mounted.

## Check it yourself

```sh
scripts/test                                                   # all of the above that has a test
grep -A20 'func Filters' src/pkg/sentry/devices/xeproxy/seccomp_filters.go
git -C .work/gvisor diff --stat                                # what changes in gVisor's files
dist/runsc flags 2>&1 | grep -A1 xeproxy                       # off by default
```

## Weak spots

- No limit on GPU memory, buffers, VMs or queues.
- Failed binds use up address space in the Sentry for as long as it runs.
- Waiting on fences is not part of the random commands.
- The filter's `mmap` rule is broader than the GPU needs, as it accepts any open file.
- The rest is in the [threat model](0001-threat-model.md).
