#!/usr/bin/env bash
# Opt-in Claude Code SessionStart handoff hook: injects the latest engram handoff in its own block.
# Thin wrapper; rendering and failure handling live in `adapters/lib/engram-handoff-start.sh`.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
lib="$script_dir/../lib/engram-handoff-start.sh"
if [[ ! -r "$lib" ]]; then
  printf '{}\n'
  exit 0
fi
exec bash "$lib"
