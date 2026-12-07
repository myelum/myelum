/**
 * Opt-in Pi lifecycle extension for Engram fenced timer leases (`docs/ARCHITECTURE.md:125-129`).
 * Strict no-op unless ENGRAM_STORY is set in the environment.
 */
import { execFile, execFileSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

interface LeaseState {
	run: string;
	session: string;
	story: string;
	root: string;
	model: string;
	claimId: string | null;
	claimAttempt: number;
	beatSeq: number;
	pendingSeq: number | null;
	pendingModel: string | null;
	lastBeatMs: number;
	inFlight: boolean;
	shuttingDown: boolean;
	timer: ReturnType<typeof setInterval> | null;
}

const ENGRAM_BIN = process.env.ENGRAM_BIN || "engram";
const HEARTBEAT_MS = 20_000;

function deterministicUuid(seed: string): string {
	const hex = createHash("sha256").update(seed).digest("hex").slice(0, 32);
	return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function sendEngramAsync(root: string, payload: Record<string, unknown>): Promise<Record<string, unknown> | null> {
	return new Promise((resolve) => {
		const child = execFile(
			ENGRAM_BIN,
			["--root", root, "request"],
			{ timeout: 5_000, maxBuffer: 65_536 },
			(_err, stdout) => {
				try {
					resolve(JSON.parse(stdout.trim()) as Record<string, unknown>);
				} catch {
					resolve(null);
				}
			},
		);
		child.stdin?.end(JSON.stringify(payload));
	});
}

function sendEngramSync(root: string, payload: Record<string, unknown>): void {
	const encoded = JSON.stringify(payload);
	for (let attempt = 0; attempt < 3; attempt++) {
		try {
			const out = execFileSync(ENGRAM_BIN, ["--root", root, "request"], {
				input: encoded,
				timeout: 4_000,
				encoding: "utf8",
				stdio: ["pipe", "pipe", "ignore"],
			});
			const parsed = JSON.parse(out.trim()) as { ok?: boolean; error?: { retryable?: boolean } };
			if (parsed.ok === true || parsed.error?.retryable !== true) {
				return;
			}
		} catch (err) {
			const stdout = (err as { stdout?: string | Buffer })?.stdout;
			if (stdout) {
				try {
					const parsed = JSON.parse(String(stdout).trim()) as {
						error?: { retryable?: boolean };
					};
					if (parsed.error?.retryable !== true) {
						return;
					}
				} catch {
					return;
				}
			} else {
				// Best-effort release on shutdown; 90s timer TTL covers hard exit.
				return;
			}
		}
	}
}

export default function (pi: ExtensionAPI) {
	const story = process.env.ENGRAM_STORY?.trim();
	if (!story) return;

	const state: LeaseState = {
		run: randomUUID(),
		session: "",
		story,
		root: process.env.ENGRAM_ROOT?.trim() || process.cwd(),
		model: "unknown",
		claimId: null,
		claimAttempt: 0,
		beatSeq: 0,
		pendingSeq: null,
		pendingModel: null,
		lastBeatMs: 0,
		inFlight: false,
		shuttingDown: false,
		timer: null,
	};

	const stopTimer = () => {
		if (state.timer) {
			clearInterval(state.timer);
			state.timer = null;
		}
	};

	const releaseFenceSync = (claimId: string) => {
		const reqId = deterministicUuid(`pi:release:${state.run}:${claimId}`);
		sendEngramSync(state.root, {
			v: 1,
			op: "release",
			args: {
				story: state.story,
				claimId,
				run: state.run,
				requestId: reqId,
			},
		});
	};

	const sendHeartbeat = async (force: boolean) => {
		if (state.shuttingDown || !state.claimId || state.inFlight) return;
		const now = Date.now();
		if (!force && state.pendingSeq === null && now - state.lastBeatMs < HEARTBEAT_MS) return;

		const seq = state.pendingSeq ?? state.beatSeq + 1;
		const model = state.pendingModel ?? state.model;
		state.pendingSeq = seq;
		state.pendingModel = model;
		state.inFlight = true;
		try {
			const resp = await sendEngramAsync(state.root, {
				v: 1,
				op: "heartbeat",
				args: {
					story: state.story,
					claimId: state.claimId,
					run: state.run,
					beatSeq: seq,
					model,
				},
			});
			if (resp?.ok === true) {
				state.beatSeq = seq;
				state.pendingSeq = null;
				state.pendingModel = null;
				state.lastBeatMs = Date.now();
			} else {
				const err = resp?.error as { code?: string } | undefined;
				if (err?.code === "lease_lost") {
					state.claimId = null;
					state.claimAttempt += 1;
					state.pendingSeq = null;
					state.pendingModel = null;
					stopTimer();
				}
			}
		} finally {
			state.inFlight = false;
		}
	};

	const ensureClaimed = async () => {
		if (state.shuttingDown || state.claimId || state.inFlight) return;
		if (!state.session) {
			state.session = `pi-${state.run.slice(0, 12)}`;
		}
		state.inFlight = true;
		try {
			const turn = `pi-start-${state.run.slice(0, 8)}-${state.claimAttempt}`;
			const reqId = deterministicUuid(`pi:claim:${state.run}:${state.session}:${state.story}:${state.claimAttempt}`);
			const resp = await sendEngramAsync(state.root, {
				v: 1,
				op: "claim",
				args: {
					story: state.story,
					requestId: reqId,
					run: state.run,
					turn,
					session: state.session,
					harness: "pi",
					model: state.model,
					leaseMode: "timer",
				},
			});
			if (resp?.ok === true) {
				const data = resp.data as { claimId?: string } | undefined;
				if (data?.claimId) {
					if (state.shuttingDown) {
						// Shutdown arrived while claim was in flight: release immediately to prevent leak.
						releaseFenceSync(data.claimId);
						return;
					}
					state.claimId = data.claimId;
					state.beatSeq = 0;
					state.pendingSeq = null;
					state.pendingModel = null;
					state.lastBeatMs = Date.now();
					stopTimer();
					state.timer = setInterval(() => {
						void sendHeartbeat(true);
					}, HEARTBEAT_MS);
					state.timer.unref?.();
				}
			}
		} finally {
			state.inFlight = false;
		}
	};

	const onProcessExit = () => {
		shutdownAndRelease();
	};
	const sigTermHandler = () => {
		shutdownAndRelease();
		if (process.listenerCount("SIGTERM") === 0) {
			process.kill(process.pid, "SIGTERM");
		}
	};
	const sigHupHandler = () => {
		shutdownAndRelease();
		if (process.listenerCount("SIGHUP") === 0) {
			process.kill(process.pid, "SIGHUP");
		}
	};

	const cleanupProcessListeners = () => {
		process.off("beforeExit", onProcessExit);
		process.off("exit", onProcessExit);
		process.off("SIGTERM", sigTermHandler);
		process.off("SIGHUP", sigHupHandler);
	};

	const shutdownAndRelease = () => {
		state.shuttingDown = true;
		stopTimer();
		cleanupProcessListeners();
		if (!state.claimId) return;
		const claimId = state.claimId;
		state.claimId = null;
		releaseFenceSync(claimId);
	};

	// Never hook SIGINT (Ctrl+C interrupts a turn, not the session). Hook abrupt exit & termination signals.
	process.on("beforeExit", onProcessExit);
	process.on("exit", onProcessExit);
	process.on("SIGTERM", sigTermHandler);
	process.on("SIGHUP", sigHupHandler);

	pi.on("session_start", (_event, ctx) => {
		state.session = ctx.sessionManager?.getSessionId?.() || `pi-${state.run.slice(0, 12)}`;
		state.root = process.env.ENGRAM_ROOT?.trim() || ctx.cwd || process.cwd();
		state.model = ctx.model?.id || "unknown";
	});

	pi.on("model_select", (_event, ctx) => {
		state.model = ctx.model?.id || state.model;
	});

	pi.on("agent_start", async () => {
		await ensureClaimed();
	});

	pi.on("turn_end", async () => {
		await sendHeartbeat(false);
	});

	pi.on("tool_result", async () => {
		await sendHeartbeat(false);
	});

	// Keep timer alive through agent_end and human waits (`ARCHITECTURE.md:125`).
	pi.on("session_shutdown", () => {
		shutdownAndRelease();
	});
}
