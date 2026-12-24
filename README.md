# gvisor-intel-gpu

Intel GPUs inside [gVisor](https://gvisor.dev) sandboxes. gVisor puts its own small kernel between a
program and Linux, and refuses devices it does not understand. It has proxies for NVIDIA GPUs and
Google TPUs, but none for Intel. This project adds `xeproxy`, for cards that use Linux's `xe` driver,
such as the Arc Pro B60.

A program in an ordinary container talks to the GPU driver directly. Here it reaches a **checked subset
of 13 driver commands**: each is copied, checked field by field, and sent on as the sandbox's own copy.

> [!WARNING]
> **Experimental, and tested on one card.** The code was written with an AI assistant (Claude) and has
> had no independent security review. See [Status](#status) and
> [what it does not stop](#what-it-does-not-stop) before you rely on it. Not affiliated with Google,
> the gVisor project or Intel.

```mermaid
flowchart LR
  subgraph Sandbox["gVisor sandbox"]
    App["Program<br/>PyTorch, Level Zero, OpenCL"]
    Sentry["Sentry, gVisor's kernel<br/><b>xeproxy</b>: copy, check, record"]
  end
  Filter["System call filter<br/>13 exact ioctl numbers"]
  Driver["Linux · xe driver"]
  GPU[("Intel GPU")]

  App -->|driver command| Sentry
  Sentry -->|its own checked copy| Filter --> Driver --> GPU
  App <-.->|buffers, mapped directly| GPU
```

Calculations and buffer contents take the dotted path, without gVisor in between. That is why long jobs
run at nearly full speed.

## What it checks

| | In an ordinary container | Here |
|---|---|---|
| Driver commands | Every command a render node has | **13**, those that compute programs were recorded using |
| Pointers in commands | Followed by the driver in the program's memory | Replaced by the sandbox's own copies |
| Reserved fields, unknown flags and extensions | Up to the driver | Refused |
| Program memory used by the GPU | Pinned by the driver | Also held by the sandbox until the GPU has let go |
| Sharing buffers with other processes or devices | Yes | **No** |
| Performance counters, which show other users' work | If the host permits it | **No** |
| Screen control, old global buffer names | Node-dependent | **No** |
| `/sys` | The host's | A copy of the few files that describe this GPU |

A second layer backs this up: the filter on gVisor itself lets only those 13 ioctl numbers through to
Linux, so a hijacked Sentry cannot send others either. The proxy is **off by default**. Without
`--xeproxy` neither the device nor the extra system calls exist.

### What it does not stop

- **Bugs in the `xe` driver or the GPU that valid commands can trigger.** What a program runs *on* the
  GPU is not checked. Fewer commands reach the driver, but it still runs in Linux.
- **One job slowing down another.** Next to a greedy job, a normal one fell to about a fifth of its speed.
- **Using up GPU memory.** The proxy sets no limit of its own.
- **Leftovers in GPU memory.** Clearing it between jobs is the driver's task, and is not tested here.

More in the [threat model](docs/security/0001-threat-model.md). The
**[hardening reference](docs/security/0002-hardening.md)** lists every restriction with its reason and its test.

## Speed

Compared with the same container without gVisor, on an Arc Pro B60:

| | Speed kept |
|---|---|
| Training, image and text models | 99.9% |
| Text generation, Qwen3 4B | 99% |
| Text generation, 8 requests at once | 97% |
| Copying to the card | 99.8% |
| Thousands of tiny jobs, the worst case | 63% |

Each job costs about 14 µs more, and starting up takes about 1.4 s longer. The host's processor works
harder: 33–87% more processor time in these tests.

<sub>70 runs, middle of five rounds per side, December 2026, with an earlier version that allowed 31
commands. The current version was checked with six kinds of GPU job, with correct results at about the
same speed, but not with the full series.</sub>

## Build

Needs Podman. Everything runs in throwaway containers, and only `scripts/assemble` downloads code.

```sh
scripts/build                 # runsc in dist/; --reproducible builds twice and compares
```

This repository does not contain gVisor. [`UPSTREAM`](UPSTREAM) names a commit; the build fetches it,
applies [`patches/`](patches/) (about 100 lines in 13 of gVisor's files), and adds [`src/`](src/).

## Use

Keep `runsc` and the `gvisor-bin` folder next to each other:

```sh
podman --runtime "$PWD/dist/runsc" --runtime-flag=xeproxy run --rm --network=none \
  --device /dev/dri/renderD128 --tmpfs /dev/shm:rw,size=2g IMAGE COMMAND
```

- The card must use the `xe` driver: `basename "$(readlink /sys/class/drm/renderD128/device/driver)"`.
  The older `i915` driver has different commands and is refused.
- `--tmpfs /dev/shm` avoids a hang in Python programs with several processes. Stock gVisor has it too.
- A sandbox with a GPU cannot be saved and resumed.

## Status

| | State |
|---|---|
| PyTorch training, text generation, reranking, OpenCL device listing | Worked on one Arc Pro B60 |
| Bookkeeping, refused commands, random commands | Tested with a pretend driver, in CI |
| The six bugs found so far, all in this project's own code | Fixed; CI puts each one back and expects its test to fail |
| One training run stalled, with an early version | **Unexplained.** Not seen again in 35 benchmark runs |
| Other `xe` cards, Vulkan, several GPUs, days of running | Not tried |
| `i915` cards | Not supported yet |

## Repository map

| Path | What |
|---|---|
| `src/pkg/sentry/devices/xeproxy` | The proxy and its tests |
| `src/pkg/sentry/devices/xeproxy/xesysfs`, `src/pkg/sentry/fsimpl/sys` | The small copy of `/sys` |
| `src/runsc/specutils` | Finding the GPU in the container's configuration |
| `patches/` | Every change to gVisor's own files |
| `UPSTREAM` | The gVisor commit this is built on |
| `uapi/` | Linux's headers, which the Go structs are checked against |
| `scripts/`, `build/`, `tests/` | Build, test, lint, update |

## Test

```sh
scripts/assemble
scripts/test                  # all suites, in parallel; no GPU needed
scripts/lint                  # gofmt, go vet and ShellCheck
scripts/update                # move to the newest gVisor, then build and test
```

The `sandbox` suite starts real sandboxes in a microVM and needs `scripts/build` and Podman's `krun`
runtime (`crun-krun`).

Report vulnerabilities [privately](SECURITY.md). More: [how it works](docs/design/0001-architecture.md).

## License

Apache-2.0, like gVisor. The headers in `uapi/` come from Linux and are MIT.
