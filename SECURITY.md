# Security

This code decides what a sandboxed program may ask of a GPU driver in the host's kernel. Please report
a way to get an unchecked command, pointer or handle to the driver, to reach memory outside the
program's own, or to crash or take over the Sentry **privately**:
[report a vulnerability](https://github.com/franticplant/gvisor-intel-gpu/security/advisories/new).

Bugs in gVisor itself belong with [its maintainers](https://github.com/google/gvisor/security/policy).
Check whether it also happens without `--xeproxy`.

One person maintains this in their spare time, so there is no guaranteed response time. Only the latest
version gets fixes. A build contains gVisor as of the commit in `UPSTREAM` and does not update itself:
rebuild when gVisor publishes a security fix.

What is and is not defended against is in the [threat model](docs/security/0001-threat-model.md).
Every restriction, and the known weak spots, are in the [hardening reference](docs/security/0002-hardening.md).
