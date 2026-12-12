/** Pi hooks for file-scoped Engram context and best-effort shutdown checkpoints. */
import { spawn } from "node:child_process";
import { accessSync, constants, realpathSync } from "node:fs";
import { lstat, realpath } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, delimiter, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const MAX_OUTPUT = 65_536;
const MATCH_TIMEOUT_MS = 3_000;
const CHECKPOINT_TIMEOUT_MS = 5_000;
const FILE_TOOLS = new Set(["read", "edit", "write"]);
const SESSION_ID = /^[A-Za-z0-9_-]{1,128}$/;

type HookOptions = { cwd: string; signal: AbortSignal; env?: NodeJS.ProcessEnv; input?: string };
type MemoryCmd = { binary: string; prefix: string[] };

function isUnifiedMyelumName(binPath: string): boolean {
	const base = basename(binPath).toLowerCase().replace(/\.exe$/, "");
	return base === "myelum" || base === "myelum-offline";
}

function findExecutableOnPath(name: string): string | null {
	const raw = process.env.PATH ?? "";
	for (const dir of raw.split(delimiter)) {
		if (!dir) continue;
		const cand = join(dir, name);
		try {
			accessSync(cand, constants.X_OK);
			return cand;
		} catch {
			// continue searching PATH
		}
	}
	return null;
}

/** Resolve `myelum` first (using `memory` subcommand), falling back to legacy `engram`. */
export function resolveMemoryCmd(): MemoryCmd {
	const myelumEnv = process.env.MYELUM_BIN?.trim();
	if (myelumEnv) return { binary: myelumEnv, prefix: ["memory"] };
	const engramEnv = process.env.ENGRAM_BIN?.trim();
	if (engramEnv) {
		return { binary: engramEnv, prefix: isUnifiedMyelumName(engramEnv) ? ["memory"] : [] };
	}
	const myelumOnPath = findExecutableOnPath("myelum");
	if (myelumOnPath) return { binary: myelumOnPath, prefix: ["memory"] };
	return { binary: "engram", prefix: [] };
}

// Change directory in the child so a stalled mount cannot block spawn in Pi.
const RUN_IN_CWD = 'cd -- "$1" || exit; shift; exec -- "$@"';
// Keep timeout in the hook's process group. Only supply a grace period if the script omitted
// one: uutils timeout rejects duplicate --kill-after options (GNU accepts the last one).
const FOREGROUND_TIMEOUT = `() {
	local arg
	for arg; do
		case "$arg" in
			-k|-k?*|--kill-after|--kill-after=*) command timeout --foreground "$@"; return ;;
			--) break ;;
			-*) ;;
			*) break ;;
		esac
	done
	command timeout --foreground --kill-after=0.25 "$@";
}`;

/** Runs an isolated hook process group with bounded output and best-effort cancellation. */
export function runHookCommand(command: string, args: string[], options: HookOptions): Promise<string | null> {
	const { cwd, signal, env, input } = options;
	if (signal.aborted) return Promise.resolve(null);
	return new Promise<string | null>((resolve) => {
		const child = spawn("bash", ["-c", RUN_IN_CWD, "engram-pi", cwd, command, ...args], {
			detached: true, env: { ...process.env, ...env, "BASH_FUNC_timeout%%": FOREGROUND_TIMEOUT },
			stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
		});
		let size = 0;
		let done = false;
		const stdout: Buffer[] = [];
		const finish = (text: string | null) => {
			done = true;
			signal.removeEventListener("abort", stop);
			resolve(text);
		};
		const stop = () => {
			if (done) return;
			try {
				if (child.pid !== undefined) process.kill(-child.pid, "SIGKILL");
			} catch {
				child.kill("SIGKILL");
			}
			for (const pipe of [child.stdin, child.stdout, child.stderr]) pipe?.destroy();
			child.unref();
			finish(null);
		};
		const count = (chunk: Buffer) => {
			size += chunk.length;
			if (size > MAX_OUTPUT) stop();
		};
		child.stdout?.on("data", (chunk: Buffer) => { count(chunk); if (!done) stdout.push(chunk); });
		child.stderr?.on("data", count);
		child.stdin?.on("error", stop);
		child.once("error", stop);
		child.once("close", (code) => { if (!done) finish(code === 0 ? Buffer.concat(stdout).toString("utf8") : null); });
		signal.addEventListener("abort", stop, { once: true });
		child.stdin?.end(input);
	}).catch(() => null);
}

/** Stop waiting at the deadline even if a filesystem operation cannot be cancelled. */
function untilAbort<T>(pending: Promise<T>, signal: AbortSignal): Promise<T | null> {
	return new Promise((resolve) => {
		const abort = () => finish(null);
		const finish = (value: T | null) => {
			signal.removeEventListener("abort", abort);
			resolve(value);
		};
		pending.then(finish, abort); // Observe failures even after the hook has returned.
		signal.addEventListener("abort", abort, { once: true });
		if (signal.aborted) abort();
	});
}

/** Resolve a subdirectory to the same registered root the match command would bind. */
async function registeredRoot(cmd: MemoryCmd, cwd: string, signal: AbortSignal): Promise<string | null> {
	if (await lstat(join(cwd, ".git")).catch(() => null)) return cwd;
	const stdout = await runHookCommand(cmd.binary, [...cmd.prefix, "--read-only", "status"], { cwd, signal });
	if (!stdout) return null;
	try {
		const out = JSON.parse(stdout) as { ok?: boolean; data?: { rootId?: string; roots?: Record<string, unknown> } };
		const id = out.data?.rootId;
		const root = typeof id === "string" ? out.data?.roots?.[id] : undefined;
		return out.ok === true && typeof root === "string" && isAbsolute(root) ? root : null;
	} catch {
		return null;
	}
}

/** Resolve Pi's @ and ~/ paths and confine the physical file to the ledger root. */
async function matchTarget(cmd: MemoryCmd, cwd: string, path: string, signal: AbortSignal) {
	const name = path.replace(/^@/, "");
	if (!name || name.includes("\0")) return null;
	const file = await realpath(name.startsWith("~/") ? join(homedir(), name.slice(2)) : resolve(cwd, name));
	if (signal.aborted) return null;
	const root = await registeredRoot(cmd, await realpath(cwd), signal);
	if (!root) return null;
	const rel = relative(root, file);
	return !rel || isAbsolute(rel) || rel === ".." || rel.startsWith(`..${sep}`) ? null : { root, rel };
}

/** Reuse the optional shell logger without passing it paths, output text or tool arguments. */
async function logHook(lib: string, cwd: string, hook: string, bytes: number, reason: string): Promise<void> {
	if (process.env.ENGRAM_CMDLOG !== "on") return;
	await runHookCommand("bash", ["-c", 'source "$1" && engram_log_hook pi "$2" "$3" "$4" none ""',
		"engram-pi", join(lib, "engram-log.sh"), hook, String(bytes), reason], { cwd, signal: AbortSignal.timeout(2_000) });
}

/** Register independent match and checkpoint hooks. */
export default function (pi: ExtensionAPI) {
	process.env.ENGRAM_HARNESS = "pi";
	const lib = join(dirname(realpathSync(fileURLToPath(import.meta.url))), "..", "lib");
	const script = resolve(process.env.ENGRAM_MATCH_SCRIPT || join(lib, "engram-match.sh"));
	const memoryCmd = resolveMemoryCmd();
	let session: string | null = null;

	pi.on("session_start", (_event, ctx) => {
		const id = ctx.sessionManager.getSessionId();
		session = SESSION_ID.test(id) ? id : null;
		if (session) process.env.ENGRAM_SESSION = session;
		else delete process.env.ENGRAM_SESSION;
	});

	pi.on("tool_result", async (event, ctx) => {
		const cwd = ctx.cwd;
		const id = session;
		const path = event.input.path;
		if (!id || !FILE_TOOLS.has(event.toolName) || event.isError || typeof path !== "string") return;
		if (process.env.ENGRAM_MATCH === "off") {
			await logHook(lib, cwd, "PostToolUse:match", 0, "off");
			return;
		}
		const abort = ctx.signal;
		const deadline = AbortSignal.timeout(MATCH_TIMEOUT_MS);
		const signal = abort ? AbortSignal.any([abort, deadline]) : deadline;
		const target = await untilAbort(matchTarget(memoryCmd, cwd, path, signal), signal);
		const out = target ? await runHookCommand("bash", [script, target.root, id, target.rel],
			{ cwd, signal }) : "";
		const text = out?.trimEnd();
		const reason = deadline.aborted ? "timeout" : out === null ? "error:match" : text ? "" : "no_data";
		const appended = !signal.aborted && session === id ? text : undefined;
		await untilAbort(logHook(lib, cwd, "PostToolUse:match", Buffer.byteLength(appended ?? ""), reason), signal);
		if (!appended || abort?.aborted || session !== id) return;
		return {
			content: [...event.content, { type: "text" as const, text: appended }],
			...(event.structuredContent !== undefined && { structuredContent: event.structuredContent }),
		};
	});

	pi.on("session_shutdown", async (_event, ctx) => {
		const id = session;
		session = null;
		if (!id) return;
		const cwd = ctx.cwd;
		if (process.env.ENGRAM_AUTO_CHECKPOINT === "off") {
			await logHook(lib, cwd, "SessionEnd:lifecycle", 0, "off");
			return;
		}
		const signal = AbortSignal.timeout(CHECKPOINT_TIMEOUT_MS);
		const out = await runHookCommand(
			memoryCmd.binary,
			[...memoryCmd.prefix, "handoff", "save", "--auto", "--session", id],
			{ cwd, signal },
		);
		const reason = out === null ? (signal.aborted ? "timeout" : "error:checkpoint") : "";
		await logHook(lib, cwd, "SessionEnd:lifecycle", 0, reason);
	});
}
