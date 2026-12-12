// Exercise the Pi hooks with a fake event runner and isolated subprocess fixtures.
import { afterEach, beforeEach, expect, spyOn, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import * as fsPromises from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import contextExtension from "./engram-context";
import matchExtension, { runHookCommand } from "./engram-match";

const envKeys = [
	"ENGRAM_AUTO_CHECKPOINT", "ENGRAM_BIN", "ENGRAM_CMDLOG", "ENGRAM_CONTEXT", "ENGRAM_DATA_DIR",
	"ENGRAM_HANDOFF_START", "ENGRAM_HARNESS", "ENGRAM_MATCH", "ENGRAM_MATCH_SCRIPT", "ENGRAM_ROOT",
	"ENGRAM_SESSION", "ENGRAM_STORY", "MYELUM_BIN", "PATH",
] as const;
const env = new Map(envKeys.map((key) => [key, process.env[key]]));
let cwd: string;
const session = "pi-test-session";

beforeEach(() => {
	cwd = mkdtempSync(join(tmpdir(), "engram-pi-test-"));
	mkdirSync(join(cwd, ".git"));
	mkdirSync(join(cwd, "src"));
	writeFileSync(join(cwd, "src", "a b.ts"), "");
	writeFileSync(join(cwd, "a"), "");
	for (const key of envKeys) {
		if (key !== "PATH") delete process.env[key];
	}
	process.env.ENGRAM_DATA_DIR = join(cwd, "data");
	process.env.ENGRAM_BIN = join(cwd, "missing-engram");
	process.env.ENGRAM_MATCH_SCRIPT = join(cwd, "missing-match.sh");
});

afterEach(() => {
	for (const [key, value] of env) {
		if (value === undefined) delete process.env[key];
		else process.env[key] = value;
	}
	rmSync(cwd, { recursive: true, force: true });
});

type FixtureEntry = { type: string; customType: string };
function fakePi(entries: readonly FixtureEntry[] = [], workdir = cwd, signal?: AbortSignal) {
	const ctx = { cwd: workdir, signal, sessionManager: { getSessionId: () => session, getBranch: () => entries } };
	type Handler = (event: unknown, context: typeof ctx) => unknown;
	const handlers = new Map<string, Handler[]>();
	const pi = {
		on(name: string, handler: Handler) {
			const registered = handlers.get(name) ?? [];
			registered.push(handler);
			handlers.set(name, registered);
		},
	} as unknown as ExtensionAPI;
	return {
		pi,
		async emit(name: string, fields: object = {}) {
			const results: unknown[] = [];
			for (const handler of handlers.get(name) ?? []) {
				const result = await handler({ type: name, ...fields }, ctx);
				if (result !== undefined) results.push(result);
			}
			return results;
		},
	};
}

function stubScript(key: "ENGRAM_MATCH_SCRIPT" | "ENGRAM_BIN", body: string) {
	const path = join(cwd, `${key}.sh`);
	writeFileSync(path, `#!/bin/bash\nset -euo pipefail\n${body}\n`, { mode: 0o700 });
	process.env[key] = path;
}

test("foreground timeout keeps one kill-after option and supplies a default", async () => {
	writeFileSync(join(cwd, "timeout"), '#!/bin/sh\nprintf "%s\\n" "$*"\n', { mode: 0o700 });
	const options = { cwd, env: { PATH: `${cwd}:${process.env.PATH}` }, signal: AbortSignal.timeout(3_000) };
	const run = (...args: string[]) => runHookCommand("bash", ["-c", 'timeout "$@"', "timeout-test", ...args], options);
	expect(await run("-k", "1", "3", "true")).toBe("--foreground -k 1 3 true\n");
	expect(await run("--kill-after=1", "3", "true")).toBe("--foreground --kill-after=1 3 true\n");
	expect(await run("3", "true")).toBe("--foreground --kill-after=0.25 3 true\n");
});

const content = [{ type: "text", text: "original result" }];
const structuredContent = { kept: true };
function fileResult(toolName: string, path: unknown, isError = false) {
	return { toolName, input: { path }, content, structuredContent, isError };
}

test("read, edit and write append one match part without losing result content", async () => {
	stubScript("ENGRAM_MATCH_SCRIPT", `
		[[ "$1" == "$PWD" && "$2" == "$ENGRAM_SESSION" && "$ENGRAM_HARNESS" == pi ]]
		printf 'note for %s\\n' "$3"`);
	const runner = fakePi();
	matchExtension(runner.pi);
	expect(process.env.ENGRAM_HARNESS).toBe("pi");
	await runner.emit("session_start");
	expect(process.env.ENGRAM_SESSION).toBe(session);

	for (const [tool, path] of [["read", "src/a b.ts"], ["edit", join(cwd, "src/a b.ts")], ["write", "@src/a b.ts"]]) {
		expect(await runner.emit("tool_result", fileResult(tool, path))).toEqual([
			{ content: [...content, { type: "text", text: "note for src/a b.ts" }], structuredContent },
		]);
	}
});

test("paths from a subdirectory are relative to the registered root", async () => {
	stubScript("ENGRAM_BIN", `
		[[ "$*" == '--read-only status' ]]
		printf '{"ok":true,"data":{"rootId":"project","roots":{"project":"%s"}}}\\n' "$PWD/.."`);
	stubScript("ENGRAM_MATCH_SCRIPT", `printf '%s\\n' "$3"`);
	const runner = fakePi([], join(cwd, "src"));
	matchExtension(runner.pi);
	await runner.emit("session_start");
	expect(await runner.emit("tool_result", fileResult("read", "a b.ts"))).toEqual([
		{ content: [...content, { type: "text", text: "src/a b.ts" }], structuredContent },
	]);
});

test("skips other tools, failed tools, missing paths and paths outside the registered root", async () => {
	stubScript("ENGRAM_MATCH_SCRIPT", `printf 'unexpected' > called; printf 'unexpected'`);
	const nested = join(cwd, "src");
	mkdirSync(join(nested, ".git"));
	symlinkSync("../a", join(nested, "escape"));
	const runner = fakePi([], nested);
	matchExtension(runner.pi);
	await runner.emit("session_start");
	for (const result of [fileResult("bash", "a b.ts"), fileResult("read", undefined), fileResult("edit", "../a"),
		fileResult("read", "escape"), fileResult("write", "a b.ts", true)]) {
		expect(await runner.emit("tool_result", result)).toEqual([]);
	}
	expect(() => readFileSync(join(nested, "called"))).toThrow();
});

test.each([["whitespace", "printf '  \\n'"], ["nonzero exit", "printf 'ignored'; exit 1"],
	["missing script", null]])("match fails open on %s", async (_label, body) => {
	if (body !== null) stubScript("ENGRAM_MATCH_SCRIPT", body);
	const runner = fakePi();
	matchExtension(runner.pi);
	await runner.emit("session_start");
	expect(await runner.emit("tool_result", fileResult("read", "a"))).toEqual([]);
});

test("match returns at its deadline even when realpath is still pending", async () => {
	let rejectLookup: (err: Error) => void = () => {};
	const stalled = new Promise<string>((_, reject) => { rejectLookup = reject; });
	const lookup = spyOn(fsPromises, "realpath").mockReturnValue(stalled);
	const runner = fakePi();
	matchExtension(runner.pi);
	await runner.emit("session_start");
	const pending = runner.emit("tool_result", fileResult("read", "a"));
	try {
		const watchdog = Bun.sleep(6_000).then(() => "hook still waiting on realpath");
		expect(await Promise.race([pending, watchdog])).toEqual([]);
		expect(lookup).toHaveBeenCalled();
	} finally {
		rejectLookup(new Error("late lookup failure"));
		lookup.mockRestore();
		await pending;
	}
}, 10_000);

// A TERM-ignoring grandchild leaves a PID before waiting with its pipes closed. The outer
// command keeps running so timeout, abort or overflow, not its natural exit, ends the hook.
const ignoreTerm = `trap "" TERM; echo "$BASHPID" > descendant; exec sleep 60`;

async function waitFor<T>(check: () => T | undefined): Promise<T | undefined> {
	const until = Date.now() + 1_500;
	do {
		const result = check();
		if (result !== undefined) return result;
		await Bun.sleep(15);
	} while (Date.now() < until);
}

function descendantPid(): number | undefined {
	try {
		return Number(readFileSync(join(cwd, "descendant"), "utf8")) || undefined;
	} catch {
		return undefined;
	}
}

function descendantExited(pid: number): boolean {
	try {
		// An orphan may be a zombie until the host's init reaps it; it cannot execute.
		return /^\d+ \(.*\) Z /.test(readFileSync(`/proc/${pid}/stat`, "utf8"));
	} catch {
		return true;
	}
}

async function expectDescendantKilled() {
	const pid = await waitFor(descendantPid);
	if (!pid) throw new Error("fixture never started the grandchild");
	try {
		expect(await waitFor(() => descendantExited(pid) ? "dead" : undefined)).toBe("dead");
	} finally {
		if (!descendantExited(pid)) process.kill(pid, "SIGKILL");
	}
}

test.each(["timeout", "abort", "overflow"])("match kills the TERM-ignoring grandchild on %s", async (reason) => {
	const worker = reason === "timeout" ? "timeout 60 bash" : "bash";
	const action = reason === "overflow" ? "printf '%070000d' 0 >&2" : "printf 'partial output'";
	stubScript("ENGRAM_MATCH_SCRIPT", `
		${worker} -c '${ignoreTerm}' >/dev/null 2>&1 &
		while [[ ! -s descendant ]]; do sleep 0.01; done
		${action}
		wait`);
	const controller = new AbortController();
	const runner = fakePi([], cwd, controller.signal);
	matchExtension(runner.pi);
	await runner.emit("session_start");
	const pending = runner.emit("tool_result", fileResult("read", "a"));
	if (reason === "abort") {
		await waitFor(descendantPid);
		controller.abort();
	}
	expect(await pending).toEqual([]);
	await expectDescendantKilled();
}, 10_000);

test("match opt-out still checkpoints on shutdown", async () => {
	process.env.ENGRAM_MATCH = "off";
	process.env.ENGRAM_STORY = "story-test";
	stubScript("ENGRAM_MATCH_SCRIPT", "printf 'should not match'");
	stubScript("ENGRAM_BIN", `printf '%s\\n' "$ENGRAM_HARNESS" "$ENGRAM_SESSION" "$@" >> checkpoint`);
	const runner = fakePi();
	matchExtension(runner.pi);
	await runner.emit("session_start");
	await runner.emit("agent_start");
	expect(await runner.emit("tool_result", fileResult("read", "a"))).toEqual([]);
	await runner.emit("session_shutdown");
	await runner.emit("session_shutdown");
	expect(readFileSync(join(cwd, "checkpoint"), "utf8").trim().split("\n")).toEqual([
		"pi", session, "handoff", "save", "--auto", "--session", session,
	]);
});

test("checkpoint opt-out never starts Engram", async () => {
	process.env.ENGRAM_AUTO_CHECKPOINT = "off";
	stubScript("ENGRAM_BIN", "touch checkpoint");
	const runner = fakePi();
	matchExtension(runner.pi);
	await runner.emit("session_start");
	await runner.emit("session_shutdown");
	expect(() => readFileSync(join(cwd, "checkpoint"))).toThrow();
});

test("shutdown fails open when Engram is missing", async () => {
	const runner = fakePi();
	matchExtension(runner.pi);
	await runner.emit("session_start");
	expect(await runner.emit("session_shutdown")).toEqual([]);
});

test("checkpoint timeout kills the TERM-ignoring grandchild without failing shutdown", async () => {
	stubScript("ENGRAM_BIN", `bash -c '${ignoreTerm}' >/dev/null 2>&1 & wait`);
	const runner = fakePi();
	matchExtension(runner.pi);
	await runner.emit("session_start");
	expect(await runner.emit("session_shutdown")).toEqual([]);
	await expectDescendantKilled();
}, 15_000);

test("match and checkpoint log content-free hook outcomes when opted in", async () => {
	process.env.ENGRAM_CMDLOG = "on";
	stubScript("ENGRAM_MATCH_SCRIPT", "printf 'fixture note'");
	stubScript("ENGRAM_BIN", "printf '{\"ok\":true}'");
	const runner = fakePi();
	matchExtension(runner.pi);
	await runner.emit("session_start");
	await runner.emit("tool_result", fileResult("read", "a"));
	await runner.emit("session_shutdown");
	const log = readFileSync(join(cwd, "data/logs/hooks.jsonl"), "utf8");
	expect(log).not.toContain("fixture note");
	expect(log.trim().split("\n").map((line) => JSON.parse(line))).toEqual([
		expect.objectContaining({ harness: "pi", hook: "PostToolUse:match", session, bytes: 12, emptyReason: null }),
		expect.objectContaining({ harness: "pi", hook: "SessionEnd:lifecycle", session, bytes: 0, emptyReason: null }),
	]);
});

function stubLatestHandoff() {
	stubScript("ENGRAM_BIN", `
		case " $* " in
			*" boot "*) printf '%s\\n' '{"ok":true,"data":{"latestHandoff":{"id":"7","summary":"boot preview"}}}' ;;
			*" handoff "*)
				printf '%s\\n' "$*" >> handoff-calls
				printf '%s\\n' '{"ok":true,"data":{"items":[{"summary":"whole handoff fixture","notes":"Key files and misses"}]}}' ;;
		esac`);
}

test("startup injects the whole handoff separately from boot, only once", async () => {
	stubLatestHandoff();
	const runner = fakePi();
	contextExtension(runner.pi);
	await runner.emit("session_start");
	expect(await runner.emit("before_agent_start")).toEqual([
		{ message: { customType: "engram-context", content: expect.stringContaining("boot preview"), display: false } },
		{ message: { customType: "engram-handoff-start", content: expect.stringContaining("Key files and misses"), display: false } },
	]);
	expect(await runner.emit("before_agent_start")).toEqual([]);
	const calls = readFileSync(join(cwd, "handoff-calls"), "utf8").trim().split("\n");
	expect(calls).toEqual([expect.stringContaining("handoff --id 7")]);
});

test("resumed boot history does not suppress the first whole handoff", async () => {
	stubLatestHandoff();
	const runner = fakePi([{ type: "custom_message", customType: "engram-context" }]);
	contextExtension(runner.pi);
	await runner.emit("session_start");
	expect(await runner.emit("before_agent_start")).toEqual([
		{ message: { customType: "engram-handoff-start", content: expect.stringContaining("whole handoff fixture"), display: false } },
	]);
});

test("startup does not fetch again when the active branch carries both packets", async () => {
	stubLatestHandoff();
	const runner = fakePi(["engram-context", "engram-handoff-start"].map((customType) => ({
		type: "custom_message", customType,
	})));
	contextExtension(runner.pi);
	await runner.emit("session_start");
	expect(await runner.emit("before_agent_start")).toEqual([]);
	expect(() => readFileSync(join(cwd, "handoff-calls"))).toThrow();
});

test("handoff-start opt-out leaves the boot packet intact", async () => {
	stubLatestHandoff();
	process.env.ENGRAM_HANDOFF_START = "off";
	const runner = fakePi();
	contextExtension(runner.pi);
	await runner.emit("session_start");
	expect(await runner.emit("before_agent_start")).toEqual([
		{ message: { customType: "engram-context", content: expect.stringContaining("boot preview"), display: false } },
	]);
	expect(() => readFileSync(join(cwd, "handoff-calls"))).toThrow();
});

test("prefers myelum on PATH with memory subcommand when ENGRAM_BIN and MYELUM_BIN are unset", async () => {
	delete process.env.ENGRAM_BIN;
	delete process.env.MYELUM_BIN;
	const onlyMyelum = join(cwd, "only-myelum");
	mkdirSync(onlyMyelum);
	writeFileSync(
		join(onlyMyelum, "myelum"),
		`#!/bin/bash\nset -euo pipefail\nprintf '%s\\n' "$*" >> "${join(cwd, "myelum-calls")}"\nif [[ "$*" == "memory --read-only status" ]]; then\n  printf '{"ok":true,"data":{"rootId":"p","roots":{"p":"%s"}}}\\n' "${cwd}"\nelse\n  printf '{"ok":true}\\n'\nfi\n`,
		{ mode: 0o700 },
	);
	process.env.PATH = `${onlyMyelum}:${process.env.PATH ?? ""}`;
	stubScript("ENGRAM_MATCH_SCRIPT", `printf '%s\\n' "$3"`);
	const runner = fakePi([], join(cwd, "src"));
	matchExtension(runner.pi);
	await runner.emit("session_start");
	expect(await runner.emit("tool_result", fileResult("read", "a b.ts"))).toEqual([
		{ content: [...content, { type: "text", text: "src/a b.ts" }], structuredContent },
	]);
	await runner.emit("session_shutdown");
	const calls = readFileSync(join(cwd, "myelum-calls"), "utf8").trim().split("\n");
	expect(calls).toEqual([
		"memory --read-only status",
		`memory handoff save --auto --session ${session}`,
	]);
});
