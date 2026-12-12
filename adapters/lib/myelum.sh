# shellcheck shell=bash
# Shared argument-array launcher for Myelum adapters (`myelum`-first, legacy `engram` fallback).
# Source it, do not execute it directly.
#
# Resolution order for memory operations:
# 1. Explicit MYELUM_BIN -> `"$bin" memory ...`
# 2. Explicit ENGRAM_BIN -> `"$bin" memory ...` when basename is `myelum*`, else `"$bin" ...`
# 3. `myelum` on PATH    -> `"$bin" memory ...`
# 4. `engram` on PATH    -> `"$bin" ...`

MYELUM_MEMORY_CMD=()

_myelum_is_unified_name() {
  local base="${1##*/}"
  case "$base" in
    myelum | myelum.exe | myelum.EXE | myelum-offline | myelum-offline.exe | myelum-offline.EXE)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

# Populates MYELUM_MEMORY_CMD with the argv array prefix for memory subcommands.
# Returns 0 when an executable is available, 1 otherwise.
myelum_resolve_memory_cmd() {
  local bin=""
  MYELUM_MEMORY_CMD=()
  if [[ -n "${MYELUM_BIN:-}" ]]; then
    bin="$(command -v "$MYELUM_BIN" 2>/dev/null || true)"
    [[ -n "$bin" ]] || return 1
    MYELUM_MEMORY_CMD=("$bin" memory)
    return 0
  fi
  if [[ -n "${ENGRAM_BIN:-}" ]]; then
    bin="$(command -v "$ENGRAM_BIN" 2>/dev/null || true)"
    [[ -n "$bin" ]] || return 1
    if _myelum_is_unified_name "$bin"; then
      MYELUM_MEMORY_CMD=("$bin" memory)
    else
      MYELUM_MEMORY_CMD=("$bin")
    fi
    return 0
  fi
  if bin="$(command -v myelum 2>/dev/null || true)" && [[ -n "$bin" ]]; then
    MYELUM_MEMORY_CMD=("$bin" memory)
    return 0
  fi
  if bin="$(command -v engram 2>/dev/null || true)" && [[ -n "$bin" ]]; then
    MYELUM_MEMORY_CMD=("$bin")
    return 0
  fi
  return 1
}

myelum_memory() {
  myelum_resolve_memory_cmd || return 127
  "${MYELUM_MEMORY_CMD[@]}" "$@"
}

myelum_lens() {
  local bin=""
  if [[ -n "${MYELUM_BIN:-}" ]]; then
    bin="$(command -v "$MYELUM_BIN" 2>/dev/null || true)"
    [[ -n "$bin" ]] || return 127
    "$bin" lens "$@"
    return $?
  fi
  if bin="$(command -v myelum 2>/dev/null || true)" && [[ -n "$bin" ]]; then
    "$bin" lens "$@"
    return $?
  fi
  if bin="$(command -v engram-lens 2>/dev/null || true)" && [[ -n "$bin" ]]; then
    "$bin" "$@"
    return $?
  fi
  return 127
}

myelum_decide() {
  local bin=""
  if [[ -n "${DECIDE_BIN:-}" ]]; then
    bin="$(command -v "$DECIDE_BIN" 2>/dev/null || true)"
    [[ -n "$bin" ]] || return 127
    if _myelum_is_unified_name "$bin"; then
      "$bin" decide "$@"
    else
      "$bin" "$@"
    fi
    return $?
  fi
  if [[ -n "${MYELUM_BIN:-}" ]]; then
    bin="$(command -v "$MYELUM_BIN" 2>/dev/null || true)"
    [[ -n "$bin" ]] || return 127
    "$bin" decide "$@"
    return $?
  fi
  if bin="$(command -v myelum 2>/dev/null || true)" && [[ -n "$bin" ]]; then
    "$bin" decide "$@"
    return $?
  fi
  if bin="$(command -v decide 2>/dev/null || true)" && [[ -n "$bin" ]]; then
    "$bin" "$@"
    return $?
  fi
  return 127
}

myelum_context() {
  local bin="${MYELUM_BIN:-myelum}"
  command -v "$bin" >/dev/null 2>&1 || return 127
  "$bin" context "$@"
}

myelum_preflight() {
  local bin="${MYELUM_BIN:-myelum}"
  command -v "$bin" >/dev/null 2>&1 || return 127
  "$bin" preflight "$@"
}
