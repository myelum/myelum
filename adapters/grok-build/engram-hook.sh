#!/usr/bin/env bash
# Opt-in Grok Build lifecycle hook. Leases are a no-op unless ENGRAM_STORY is set.
# SessionEnd also saves a tier-auto checkpoint unless ENGRAM_AUTO_CHECKPOINT=off.
# Terminal UI and Agents Window payloads are normalized onto the Claude Code hook, which
# owns the lease and checkpoint logic. ENGRAM_HARNESS=grok-build.
# The Terminal UI SessionEnd timeout defaults to 1.5s and clips anything above 60s;
# hooks.tui.json and hooks.agents.json set 15s so the checkpoint is not cut off.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR source=payload.sh
source "$script_dir/payload.sh" 2>/dev/null || { printf '{}\n' && exit 0; }
claude="$script_dir/../claude-code/engram-hook.sh"
[[ -r "$claude" ]] || { printf '{}\n' && exit 0; }
command -v jq >/dev/null 2>&1 || { printf '{}\n' && exit 0; }

engram_grok_read_payload
engram_grok_parse
export ENGRAM_HARNESS=grok-build
export ENGRAM_CLAIM_HARNESS=grok-build
engram_grok_lifecycle_json | bash "$claude"
