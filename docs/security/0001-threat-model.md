# Threat model

Written with an AI assistant (Claude) alongside the code, 2026-12-24. It describes what the design
intends and what the tests show. It is not an independent review.

- **Tested**: covered by a test in this repository.
- **By design**: follows from the code, without a test that attacks it.
- **Unverified**: needs the hardware or more work.

The property to keep: **a program in the sandbox reaches the GPU driver only through commands the proxy
has checked, and neither it nor the GPU reaches memory outside the program's own.**

## Model 1: a hostile program in the sandbox

It controls every byte of its commands and may run many at once.

| Attempt | Outcome | Evidence |
|---|---|---|
| Send any other driver command | Refused | Tested |
| Pass a pointer for the driver to follow | Replaced by a copy, or refused | Tested with 200,000 random commands |
| Hide a pointer in a queue setting | Only priority and time slice pass | Tested |
| Name a buffer or VM it does not own | Refused, or unknown to this open file in the driver | Tested for buffers and VMs; by design for queues |
| Race commands so that a buffer gets a wrong size | One lock covers command and record | Tested |
| Have the GPU use memory after it was freed | Freed after the driver has let go | Tested with a pretend driver |
| Use addresses from a failed command | Blocked for good | Tested |
| Change parameters after the check | The driver sees only the copy | By design |
| Read performance counters | No such command | By design |
| Use up GPU memory or time | **Possible** | No limits in the proxy |
| Use up address space in the Sentry with failed binds | **Possible**; harms its own sandbox | By design |
| Trigger a driver or GPU bug with valid commands or GPU programs | **Possible** | See model 3 |

## Model 2: a hijacked Sentry

The Sentry's own system call filter then remains. It allows the 13 driver commands by number, on any open file, but
not a check of what they contain. It also allows some forms of `mmap`, `mremap` and `munmap`, and
opening the device files prepared for the sandbox. Use a further sandbox around gVisor, such as a
container with its own user namespace and SELinux or AppArmor.

## Model 3: the driver

The `xe` driver runs in the host's kernel and handles the checked commands, page tables and GPU
programs. A bug there is a bug in the host. The proxy makes fewer paths reachable, nothing more. Keep
the kernel up to date. Passing the card to a virtual machine and running gVisor there is stronger.

## Model 4: another user of the same GPU

GPU address spaces keep jobs apart; that is up to the driver and the hardware. Whether a job can read
what an earlier one left in GPU memory is **unverified**. Speed is shared unfairly.

## Known gaps

- No independent review.
- The pretend driver in the tests shows what the proxy sends, not how the real driver reacts.
- Waiting on fences is not covered by the random commands.
- One stall in an early version is unexplained.
