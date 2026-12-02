#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

MACRO_PLUGIN="/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib"
if [[ -f "${MACRO_PLUGIN}" ]]; then
  swift test -Xswiftc -load-plugin-library -Xswiftc "${MACRO_PLUGIN}"
else
  swift test
fi
