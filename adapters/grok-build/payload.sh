# shellcheck shell=bash
# Shared stdin parsing for the Grok Build adapter. Source it; do not execute it.
# Terminal UI events use hookEventName, sessionId, cwd, workspaceRoot, and GROK_* env.
# Agents Window events use hook_event_name, session_id, workspace_roots, and cursor_version.
# https://docs.grok.com/build/features/hooks
# https://docs.grok.com/build/agents-window/hooks

ENGRAM_GROK_PAYLOAD=""
ENGRAM_GROK_FIELDS=""
ENGRAM_GROK_PARSED_READY=0
ENGRAM_GROK_SURFACE="agents"
ENGRAM_GROK_EVENT=""
ENGRAM_GROK_SESSION=""
ENGRAM_GROK_CWD=""
ENGRAM_GROK_MODEL=""
ENGRAM_GROK_FILE=""
ENGRAM_GROK_TOOL=""

# Extracts the 7 newline-delimited fields from raw stdin via jq (never in argv, never via a Bash
# variable that strips NUL bytes). Rejects inputs > 65,536 bytes or containing any raw NUL byte.
_engram_grok_extract_fields() {
  if ! command -v jq >/dev/null 2>&1; then
    printf 'agents\n\n\n\n\n\n'
    return 0
  fi
  (head -c 65537 || true) | jq -Rsr \
    --arg grok_event "${GROK_HOOK_EVENT:-}" \
    --arg grok_session "${GROK_SESSION_ID:-}" \
    --arg grok_root "${GROK_WORKSPACE_ROOT:-}" \
    --arg cursor_root "${CURSOR_PROJECT_DIR:-}" '
      def obj: if type == "object" then . else {} end;
      def plain: if type == "string" and (test("[\\x00-\\x1f]") | not) then . else "" end;
      def as_obj($t):
        if ($t | type) == "object" then $t
        elif ($t | type) == "string" then ($t | fromjson? // {})
        else {} end;
      if (utf8bytelength > 65536) or contains("\u0000") then
        ["agents", "", "", "", "", "", ""] | join("\n")
      else
        ((fromjson? // null) | obj) as $p
        | (as_obj($p.tool_input // $p.toolInput)) as $input
        | (if ($p.hookEventName // "") != ""
              or ($grok_event != "" and ($p.cursor_version // "") == "" and ($p.hook_event_name // "") == "")
            then "tui" else "agents" end) as $surface
        | ($p.hook_event_name // $p.hookEventName // $grok_event // "") as $event
        | ($p.session_id // $p.sessionId // $p.conversation_id // $grok_session // "") as $session
        | ($p.cwd // $p.workspaceRoot // ($p.workspace_roots | arrays | .[0]) // $grok_root // $cursor_root // "") as $cwd
        | ($p.file_path // $input.file_path // $input.path // $input.filePath // $input.target_file // "") as $file
        | ($p.tool_name // $p.toolName // "") as $tool
        | [$surface, ($event | plain), ($session | plain), ($cwd | plain), (($p.model // "") | plain),
            ($file | plain), ($tool | plain)]
        | join("\n")
      end
    ' || printf 'agents\n\n\n\n\n\n'
}

# Reads and parses raw bounded stdin directly through jq without storing raw bytes in Bash.
engram_grok_read_payload() {
  ENGRAM_GROK_PAYLOAD=""
  ENGRAM_GROK_FIELDS="$(_engram_grok_extract_fields)"
  ENGRAM_GROK_PARSED_READY=1
}

# Fills the ENGRAM_GROK_* fields from the parsed payload and the hook environment.
# Unreadable, NUL-containing, or >64 KiB input leaves the surface as `agents` and fields empty.
engram_grok_parse() {
  local fields
  if ((ENGRAM_GROK_PARSED_READY == 1)); then
    fields="$ENGRAM_GROK_FIELDS"
    ENGRAM_GROK_PARSED_READY=0
  else
    fields="$(printf '%s' "${ENGRAM_GROK_PAYLOAD:-}" | _engram_grok_extract_fields)"
  fi
  {
    IFS= read -r ENGRAM_GROK_SURFACE || true
    IFS= read -r ENGRAM_GROK_EVENT || true
    IFS= read -r ENGRAM_GROK_SESSION || true
    IFS= read -r ENGRAM_GROK_CWD || true
    IFS= read -r ENGRAM_GROK_MODEL || true
    # shellcheck disable=SC2034 # read by engram-match.sh
    IFS= read -r ENGRAM_GROK_FILE || true
    # shellcheck disable=SC2034 # read by engram-match.sh
    IFS= read -r ENGRAM_GROK_TOOL || true
  } <<<"$fields"
  [[ -n "$ENGRAM_GROK_SURFACE" ]] || ENGRAM_GROK_SURFACE="agents"
}

# Prints the Claude Code event name for this Grok event.
engram_grok_canon_event() {
  case "$ENGRAM_GROK_EVENT" in
    sessionStart | SessionStart) printf 'SessionStart' ;;
    sessionEnd | SessionEnd) printf 'SessionEnd' ;;
    beforeSubmitPrompt | UserPromptSubmit) printf 'UserPromptSubmit' ;;
    preToolUse | PreToolUse) printf 'PreToolUse' ;;
    postToolUse | PostToolUse) printf 'PostToolUse' ;;
    postToolUseFailure | PostToolUseFailure | StopFailure) printf 'StopFailure' ;;
    stop | Stop) printf 'Stop' ;;
    *) printf '%s' "$ENGRAM_GROK_EVENT" ;;
  esac
}

# One Claude-shaped lifecycle payload, for adapters/claude-code/engram-hook.sh.
engram_grok_lifecycle_json() {
  local event
  event="$(engram_grok_canon_event)"
  jq -nc --arg event "$event" --arg session "$ENGRAM_GROK_SESSION" \
    --arg cwd "$ENGRAM_GROK_CWD" --arg model "$ENGRAM_GROK_MODEL" \
    '{hook_event_name:$event, session_id:$session, cwd:$cwd, model:$model}'
}

# Agents Window sessionStart / postToolUse output. `$1` is additional_context, or empty.
# A session id outside the adapter's alphabet is omitted rather than written into env.
engram_grok_agents_output() {
  local text="${1:-}"
  jq -nc --arg session "$ENGRAM_GROK_SESSION" --arg text "$text" '
    (if ($session | test("^[A-Za-z0-9_-]{1,128}$"))
      then {env: {ENGRAM_HARNESS: "grok-build", ENGRAM_SESSION: $session}}
      else {} end)
    + (if $text != "" then {additional_context: $text} else {} end)
  '
}
