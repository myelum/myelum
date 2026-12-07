# shellcheck shell=bash
# Git helpers shared by the adapter scripts. Source it, do not run it. The caller sets `deadline`
# (a SECONDS value) and GIT_TIMEOUT_SECS before sourcing.
: "${deadline:?}" "${GIT_TIMEOUT_SECS:?}"

# Prints the smaller of step limit `$1` and the whole seconds left before `deadline`; fails when
# no time is left, so a caller never runs past its overall deadline.
step_limit() {
  local left=$((deadline - SECONDS))
  ((left > 0)) || return 1
  printf '%s' "$((left < $1 ? left : $1))"
}

# Absolute git path query (`--git-dir`, `--git-common-dir`, `--show-toplevel`) for `$1`.
git_path() {
  local limit
  limit="$(step_limit "$GIT_TIMEOUT_SECS")" || return 1
  timeout "$limit" git -C "$1" rev-parse --path-format=absolute "$2" 2>/dev/null </dev/null
}

# Prints the main worktree and the top level of `$1`, one per line, when `$1` is a linked
# worktree of the same repository.
main_worktree_of() {
  local dir="$1" git_dir common top main limit
  git_dir="$(git_path "$dir" --git-dir)" || return 1
  common="$(git_path "$dir" --git-common-dir)" || return 1
  top="$(git_path "$dir" --show-toplevel)" || return 1
  [[ -n "$common" && "$git_dir" != "$common" ]] || return 1
  limit="$(step_limit "$GIT_TIMEOUT_SECS")" || return 1
  main="$(timeout "$limit" git -C "$dir" worktree list --porcelain 2>/dev/null </dev/null \
    | sed -n '1s/^worktree //p')" || return 1
  [[ -n "$main" && -d "$main" && "$main" != "$top" ]] || return 1
  [[ "$(git_path "$main" --git-common-dir)" == "$common" ]] || return 1
  printf '%s\n%s\n' "$main" "$top"
}
