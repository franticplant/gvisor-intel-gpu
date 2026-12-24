#!/usr/bin/env bash
# Runs inside a microVM or a privileged container (scripts/test sandbox).
set -euo pipefail

cd /tmp
mkdir bin
cp -r /src/dist/. bin/
runsc=(bin/runsc --root=/tmp/state --network=none --ignore-cgroups)

out=$("${runsc[@]}" 'do' uname -v 2>/tmp/log) || { cat /tmp/log; exit 1; }
echo "in the sandbox: $out"
out=$("${runsc[@]}" --xeproxy 'do' echo started 2>/tmp/log) || { cat /tmp/log; exit 1; }
[[ $out == started ]]
echo "starts with --xeproxy on a machine without an Intel GPU"
bin/runsc flags 2>&1 | grep -A1 -- '-xeproxy' | tee /tmp/flag
if grep -q 'default true' /tmp/flag; then exit 1; fi
echo "the proxy is off unless asked for"
