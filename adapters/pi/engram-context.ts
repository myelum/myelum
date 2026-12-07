/**
 * Opt-in Pi extension: injects boot and whole-handoff packets once per session.
 * The shared SessionStart scripts render them; only ENGRAM_AUTO_INIT=on makes them write.
 */
import { realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI, SessionEntry } from "@earendil-works/pi-coding-agent";
import { runHookCommand } from "./engram-match";

const PACKETS = ["engram-context", "engram-handoff-start"] as const;
// The shared script stops itself after about 8 s; this is the hard backstop.
const SCRIPT_TIMEOUT_MS = 12_000;

/** Resolves the shared script through any symlink in `~/.pi/agent/extensions/`. */
function sharedScriptPath(packet: typeof PACKETS[number]): string | null {
	try {
		const self = realpathSync(fileURLToPath(import.meta.url));
		return join(dirname(self), "..", "lib", `${packet}.sh`);
	} catch {
		return null;
	}
}

/** Runs the shared script for `cwd`; resolves to its `additionalContext` text or `null`. */
export async function loadContext(script: string, cwd: string, session?: string): Promise<string | null> {
	const stdout = await runHookCommand("bash", [script], {
		cwd, signal: AbortSignal.timeout(SCRIPT_TIMEOUT_MS),
		env: { ...process.env, ENGRAM_HARNESS: "pi", ENGRAM_SESSION: session ?? process.env.ENGRAM_SESSION },
		input: JSON.stringify({ hook_event_name: "SessionStart", cwd }),
	});
	if (!stdout) return null;
	try {
		const out = JSON.parse(stdout) as { hookSpecificOutput?: { additionalContext?: unknown } };
		const text = out.hookSpecificOutput?.additionalContext;
		return typeof text === "string" && text.trim() ? text : null;
	} catch {
		return null;
	}
}

/** True when the current branch already carries this packet (resume, fork, reload). */
function alreadyInjected(entries: readonly SessionEntry[], customType: string): boolean {
	return entries.some((entry) => entry.type === "custom_message" && entry.customType === customType);
}

/** Start and deliver each packet independently so a missing packet cannot hide the other. */
function registerPacket(pi: ExtensionAPI, customType: typeof PACKETS[number]) {
	const script = sharedScriptPath(customType);
	if (!script) return;

	let pending: Promise<string | null> | null = null;

	pi.on("session_start", (_event, ctx) => {
		pending = null;
		try {
			if (alreadyInjected(ctx.sessionManager.getBranch(), customType)) return;
		} catch {
			// An unreadable branch is treated as empty.
		}
		pending = loadContext(script, ctx.cwd || process.cwd(), ctx.sessionManager.getSessionId());
	});

	pi.on("before_agent_start", async () => {
		const load = pending;
		pending = null;
		if (!load) return;
		const text = await load;
		if (!text) return;
		return { message: { customType, content: text, display: false } };
	});
}

/** Register the enabled startup packets in delivery order. */
export default function (pi: ExtensionAPI) {
	if (process.env.ENGRAM_CONTEXT === "off") return;
	registerPacket(pi, "engram-context");
	if (process.env.ENGRAM_HANDOFF_START !== "off") registerPacket(pi, "engram-handoff-start");
}
