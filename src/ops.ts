/**
 * Seatbelt sandboxed execution for pi's bash tool: a BashOperations
 * implementation that spawns `sandbox-exec -f <profile.sb> <shell> -c <cmd>`.
 *
 * Guarantees (same as pi-landrun): if sandbox-exec is missing or unusable,
 * exec() REJECTS — it never falls back to unsandboxed execution.
 *
 * Each run writes the current profile (from getProfile()) to a fresh temp
 * dir and removes it after close. Sandboxed executions run serialized so
 * the captured output tails stay matched to the call being post-processed
 * (pi executes bash tools in parallel).
 *
 * Test seams: `createOperationsFromExec` takes any ExecFn (used with stubs);
 * the real binary can be pinned via opts.sandboxExecBin or env
 * PI_SEATBELT_BIN (also used to simulate a missing binary in tests).
 */
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { BashOperations } from "@earendil-works/pi-coding-agent";

const TAIL_BYTES = 8192;

export type ExecResult = { exitCode: number | null; stdoutTail: string; stderrTail: string };
export type ExecOptions = {
	onData: (d: Buffer) => void;
	signal?: AbortSignal;
	timeout?: number;
};
export type ExecFn = (command: string, cwd: string, options: ExecOptions) => Promise<ExecResult>;

export function resolveSandboxExecBin(override?: string): string {
	return override ?? process.env.PI_SEATBELT_BIN ?? "/usr/bin/sandbox-exec";
}

/**
 * Smoke test at session start (replaces Landlock ABI detection): prove the
 * sandbox can actually run a trivial command. Throws on failure with the
 * captured stderr in the message.
 */
export function smokeTestSandboxExec(
	run: () => { stdout: string; stderr: string; error?: Error } = () => {
		const bin = resolveSandboxExecBin();
		try {
			fs.accessSync(bin, fs.constants.X_OK);
		} catch {
			throw new Error(`pi-seatbelt: sandbox-exec not found or not executable at ${bin}`);
		}
		const r = spawnSync(bin, ["-p", "(version 1)(allow default)", "/bin/echo", "seatbelt-smoke"], {
			encoding: "utf8",
			timeout: 30_000,
		});
		if (r.error) throw r.error;
		return { stdout: r.stdout ?? "", stderr: r.stderr ?? "", error: undefined };
	},
): void {
	const { stdout, stderr, error } = run();
	if (error) {
		throw new Error(`pi-seatbelt: sandbox-exec smoke test failed: ${error.message}`);
	}
	const combined = `${stdout}\n${stderr}`.trim();
	if (combined !== "seatbelt-smoke") {
		throw new Error(`pi-seatbelt: sandbox-exec smoke test failed: ${stderr.trim() || combined.slice(0, 300)}`);
	}
}

/**
 * Shared core: serializes executions through a promise chain and keeps the
 * last run's output tails for denial sniffing.
 */
export function createOperationsFromExec(execFn: ExecFn): BashOperations & {
	getLastTail(): { stdoutTail: string; stderrTail: string };
} {
	let stdoutTail = "";
	let stderrTail = "";
	let chain: Promise<unknown> = Promise.resolve();
	const ops: BashOperations = {
		async exec(command, cwd, options) {
			const run = async () => {
				const result = await execFn(command, cwd, options as ExecOptions);
				stdoutTail = result.stdoutTail;
				stderrTail = result.stderrTail;
				return { exitCode: result.exitCode };
			};
			const result = chain.then(run, run);
			chain = result.catch(() => {});
			return result;
		},
	};
	return Object.assign(ops, {
		getLastTail(): { stdoutTail: string; stderrTail: string } {
			return { stdoutTail, stderrTail };
		},
	});
}

function killSignalNumber(name: string): number {
	const map: Record<string, number> = { SIGHUP: 1, SIGINT: 2, SIGKILL: 9, SIGTERM: 15 };
	return map[name] ?? 15;
}

export interface SeatbeltOperationsOptions {
	getProfile: () => string;
	shellPath?: string;
	sandboxExecBin?: string;
}

export function createSeatbeltOperations(opts: SeatbeltOperationsOptions): BashOperations & {
	getLastTail(): { stdoutTail: string; stderrTail: string };
} {
	const bin = resolveSandboxExecBin(opts.sandboxExecBin);
	const shell = opts.shellPath ?? "/bin/bash";

	const execFn: ExecFn = async (command, cwd, options) => {
		// fail-closed: unusable binary rejects, never falls back
		try {
			fs.accessSync(bin, fs.constants.X_OK);
		} catch {
			throw new Error(`pi-seatbelt: sandbox binary unavailable at ${bin}`);
		}

		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pi-seatbelt-"));
		const profileFile = path.join(dir, "profile.sb");
		let stdoutTail = "";
		let stderrTail = "";
		try {
			fs.writeFileSync(profileFile, opts.getProfile());
			return await new Promise<ExecResult>((resolve, reject) => {
				const child = spawn(bin, ["-f", profileFile, shell, "-c", command], {
					cwd,
					// group leader: timeout/abort kill the whole tree (sandbox-exec,
					// the shell, and every grandchild) — a lone child.kill() orphans
					// the shell, which keeps our output pipes open forever
					detached: process.platform !== "win32",
					stdio: ["ignore", "pipe", "pipe"],
				});
				const killTree = () => {
					if (!child.pid) return;
					try {
						process.kill(-child.pid, "SIGKILL");
					} catch {
						try {
							child.kill("SIGKILL");
						} catch {
							/* already gone */
						}
					}
				};
				let settled = false;
				const fail = (message: string) => {
					if (!settled) {
						settled = true;
						reject(new Error(message));
					}
				};
				const done = (exitCode: number | null) => {
					if (!settled) {
						settled = true;
						resolve({ exitCode, stdoutTail, stderrTail });
					}
				};

				child.on("error", (e: NodeJS.ErrnoException) => {
					fail(
						e.code === "ENOENT"
							? `pi-seatbelt: sandbox binary unavailable at ${bin}`
							: `pi-seatbelt: ${e.message}`,
					);
				});

				if (child.stdout)
					child.stdout.on("data", (d: Buffer) => {
						stdoutTail = (stdoutTail + d.toString()).slice(-TAIL_BYTES);
						options.onData(d);
					});
				if (child.stderr)
					child.stderr.on("data", (d: Buffer) => {
						stderrTail = (stderrTail + d.toString()).slice(-TAIL_BYTES);
						options.onData(d);
					});

				let timer: NodeJS.Timeout | undefined;
				// pi's bash tool passes `timeout` in SECONDS (its default ops
				// converts to ms itself); custom operations must convert too.
				const timeoutSec = options.timeout;
				if (timeoutSec && timeoutSec > 0) {
					timer = setTimeout(() => killTree(), timeoutSec * 1000);
				}
				options.signal?.addEventListener("abort", () => killTree(), { once: true });

				child.on("close", (code, signal) => {
					if (timer) clearTimeout(timer);
					done(code ?? (signal ? 128 + killSignalNumber(signal) : null));
				});
			});
		} finally {
			try {
				fs.rmSync(dir, { recursive: true, force: true });
			} catch {
				/* best-effort cleanup */
			}
		}
	};

	return createOperationsFromExec(execFn);
}
