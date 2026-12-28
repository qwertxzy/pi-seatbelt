/**
 * pi-seatbelt — Seatbelt (sandbox-exec) sandbox for pi's bash tool; the
 * macOS twin of pi-landrun.
 *
 * Design: docs/superpowers/specs/2026-12-28-pi-seatbelt-design.md
 * Spike findings: docs/spike-notes.md
 *
 * Replaces the built-in bash tool: agent-run commands run inside
 * `sandbox-exec -f <generated profile>` with a kernel-enforced SBPL policy:
 *
 *   - browse: listing + stat everywhere (vnode-type DIRECTORY + metadata)
 *   - read+exec: system/toolchain baseline (+ extraReadPaths)
 *   - read-write: cwd, /tmp spellings, ~/.pi, ~/.local (+ extraWritePaths)
 *   - anything else: denied at the kernel level ("Operation not permitted"),
 *     with a follow-up `grant` tool so the agent can ask the user — allow
 *     the path, an editable prefix of it (whole session), or deny
 *   - network allowed by default, toggleable per session (remote tcp+udp
 *     denied, unix sockets kept)
 *
 * Grants and file-tool gate approvals persist in the pi session via
 * pi.appendEntry (customTypes pi-seatbelt-grant / pi-seatbelt-gate) so
 * /resume, fork, and reload restore them without re-prompting.
 *
 * Commands: /yolo (toggle sandbox off entirely), /net (toggle network).
 *
 * Non-darwin or broken sandbox-exec: sandbox blocked — never silently
 * unsandboxed.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Type } from "typebox";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { createBashToolDefinition } from "@earendil-works/pi-coding-agent";
import { loadSeatbeltConfig, type SeatbeltConfig, type LoadedConfig } from "./config.ts";
import { buildProfile, type Grant } from "./profile.ts";
import { buildHint, extractPaths, looksLikeSandboxDenial } from "./hint.ts";
import {
	fileGateReason,
	isCovered,
	restoreAccess,
	GRANT_ENTRY,
	GATE_ENTRY,
	type AccessEntry,
} from "./access.ts";
import { createSeatbeltOperations, resolveSandboxExecBin, smokeTestSandboxExec } from "./ops.ts";

/**
 * The shared access dialog: allow the path (default, Enter), allow an
 * editable prefix (whole session), or deny. Returns an AccessEntry owned by
 * tool, or undefined on deny/abort.
 */
async function askAccessDialog(
	ui: { select(title: string, options: string[]): Promise<string | undefined>; input(title: string, placeholder?: string): Promise<string | undefined> },
	basePath: string,
	ownerTool: string,
): Promise<AccessEntry | undefined> {
	const choice = await ui.select("Access outside sandbox", [
		`Allow ${basePath} for this session`,
		"Allow a prefix for this session",
		"Deny",
	]);
	if (!choice || choice === "Deny") return undefined;
	if (choice === "Allow a prefix for this session") {
		let prefill = path.dirname(basePath);
		try {
			if (fs.statSync(basePath).isDirectory()) prefill = basePath;
		} catch {
			/* missing node: fall back to the parent dir */
		}
		const entered = await ui.input("Prefix to allow (directory)", prefill);
		if (entered === undefined || entered.trim() === "") return undefined;
		return { tool: ownerTool, kind: "prefix", path: path.resolve(expandTilde(entered.trim())) };
	}
	return { tool: ownerTool, kind: "path", path: basePath };
}

function expandTilde(p: string): string {
	if (p === "~") return os.homedir();
	if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
	return p;
}

function findSandboxExec(): string | undefined {
	const override = process.env.PI_SEATBELT_BIN;
	if (override) {
		try {
			fs.accessSync(override, fs.constants.X_OK);
			return override;
		} catch {
			return undefined;
		}
	}
	const local = path.join(os.homedir(), ".pi", "agent", "bin", "sandbox-exec");
	try {
		fs.accessSync(local, fs.constants.X_OK);
		return local;
	} catch {
		/* next */
	}
	for (const dir of (process.env.PATH ?? "").split(":")) {
		if (!dir) continue;
		const candidate = path.join(dir, "sandbox-exec");
		try {
			fs.accessSync(candidate, fs.constants.X_OK);
			return candidate;
		} catch {
			/* next */
		}
	}
	return undefined;
}

export default function piSeatbelt(pi: ExtensionAPI) {
	const darwin = process.platform === "darwin";
	const cwd = process.cwd();
	let cfg: LoadedConfig = {
		enabled: true, extraReadPaths: [], extraWritePaths: [], envIgnore: [], timeout: 600, warnings: [],
	};
	let sandboxActive = darwin;
	let netAllowed = true;
	let blockMode = false; // sandbox-exec unusable while sandbox on
	const grants: AccessEntry[] = []; // sandbox ruleset entries (tool "bash")
	const gateApproved: AccessEntry[] = []; // file-tool gate approvals, tool-scoped

	const getProfile = (): string => buildProfile(cfg, cwd, grants, { netAllowed });
	let bin = findSandboxExec() ?? resolveSandboxExecBin(undefined);
	let sandOps = createSeatbeltOperations({ getProfile, sandboxExecBin: bin });

	const syncStatus = (ui: {
		setStatus?: (k: string, t: string | undefined) => void;
		theme?: { fg?: (name: string, text: string) => string };
	}) => {
		let icon = "🔒";
		let color = "success";
		if (!darwin) {
			icon = "n/a";
			color = "muted";
		} else if (blockMode) {
			icon = "🚫 blocked";
			color = "error";
		} else if (!sandboxActive) {
			icon = "🔓 yolo";
			color = "error";
		} else if (!netAllowed) {
			icon = "🔒📡";
			color = "warning";
		}
		const text = `seatbelt: ${icon}`;
		const colored = ui.theme?.fg?.(color, text) ?? text;
		ui.setStatus?.("pi-seatbelt", colored);
	};

	pi.registerCommand("yolo", {
		description: "Toggle the seatbelt sandbox off entirely (yolo mode)",
		handler: async (_args, ctx) => {
			sandboxActive = !sandboxActive;
			ctx.ui.notify(
				sandboxActive
					? "pi-seatbelt: sandbox active"
					: "pi-seatbelt: YOLO — sandbox disabled (/yolo again to re-enable)",
				"info",
			);
			syncStatus(ctx.ui);
		},
	});

	pi.registerCommand("net", {
		description: "Toggle network restriction inside the sandbox (/net on, /net off)",
		handler: async (args, ctx) => {
			const arg = args.trim().split(/\s+/)[0];
			if (arg === "on" || arg === "off") netAllowed = arg === "on";
			else netAllowed = !netAllowed;
			if (!netAllowed) {
				ctx.ui.notify(
					"pi-seatbelt: network restricted — remote TCP+UDP denied, unix sockets kept; DNS may still resolve via mDNSResponder but connections fail",
					"info",
				);
			} else {
				ctx.ui.notify("pi-seatbelt: network allowed", "info");
			}
			syncStatus(ctx.ui);
		},
	});

	pi.on("session_start", async (_event, ctx) => {
		if (!darwin) {
			ctx.ui.notify(`pi-seatbelt: unsupported on ${process.platform}, sandbox off`, "warning");
			syncStatus(ctx.ui);
			return;
		}
		cfg = await loadSeatbeltConfig(ctx.cwd ?? cwd);
		for (const w of cfg.warnings) ctx.ui.notify(`pi-seatbelt: ${w}`, "warning");
		if (!cfg.enabled) sandboxActive = false;
		// session-grant store: rebuild grants + gate approvals from the session
		const restored = restoreAccess(ctx.sessionManager?.getEntries?.() ?? []);
		grants.push(...restored.grants);
		gateApproved.push(...restored.gates);
		const found = findSandboxExec();
		if (found && found !== bin) {
			bin = found;
			sandOps = createSeatbeltOperations({ getProfile, sandboxExecBin: bin });
		}
		try {
			smokeTestSandboxExec();
		} catch (e) {
			blockMode = true;
			ctx.ui.notify(`pi-seatbelt: ${(e as Error).message}`, "warning");
		}
		syncStatus(ctx.ui);
	});

	// File-tool gate: prompt for read/write/edit outside cwd + policy dirs.
	pi.on("tool_call", async (event, ctx) => {
		if (!darwin || !sandboxActive) return undefined;
		const tool = String(event.toolName ?? "").toLowerCase();
		if (tool !== "read" && tool !== "write" && tool !== "edit") return undefined;
		const target = (event.input as { path?: unknown } | undefined)?.path;
		const reason = fileGateReason(tool, String(target ?? ""), ctx.cwd ?? cwd, cfg);
		if (!reason) return undefined;
		if (isCovered(gateApproved, tool, reason) || isCovered(grants, tool, reason)) return undefined;
		if (!ctx.hasUI) {
			return {
				block: true,
				reason: `pi-seatbelt: "${tool}" targets a path outside the working directory/policy (${reason}) and cannot be approved in non-interactive mode.`,
			};
		}
		const entry = await askAccessDialog(ctx.ui, reason, tool);
		if (!entry) return { block: true, reason: `pi-seatbelt: user denied ${tool} access to ${reason}` };
		gateApproved.push(entry);
		pi.appendEntry(GATE_ENTRY, entry);
		return undefined;
	});

	// Replacement bash tool.
	const localDef = createBashToolDefinition(cwd);
	const unsandboxedDescription =
		"If true, run this command outside the sandbox. Use when you know the command requires " +
		"unsandboxed access (e.g., podman, docker, buildah, nerdctl) or when retrying a command " +
		"that previously failed with sandbox errors like 'Read-only file system' or 'Operation " +
		"not permitted'. Do NOT use unsandboxed for ordinary commands.";
	const errResult = (text: string) => ({
		content: [{ type: "text", text } as const],
		details: undefined,
		isError: true,
	});

	pi.registerTool({
		name: "bash",
		label: "Bash",
		description:
			(localDef.description ?? "Run a shell command in the current working directory.") +
			"\n\nThis tool runs commands inside a macOS Seatbelt (sandbox-exec) sandbox by default: " +
			"the working directory, /tmp and ~/.pi, ~/.local are read-write; system binaries and " +
			"toolchains are readable+executable; ANY OTHER FILE CONTENTS are denied — though " +
			"directory listing (ls, find) works everywhere. If a command fails with 'Operation not " +
			"permitted' for a path outside this policy, call the `grant` tool with that path to ask " +
			"the user, then rerun. Set `unsandboxed: true` only for container tools or retrying " +
			"sandbox-related failures; the user will confirm each time.",
		parameters: Type.Object({
			command: Type.String(),
			timeout: Type.Optional(Type.Number()),
			unsandboxed: Type.Optional(Type.Boolean({ description: unsandboxedDescription, default: false })),
		}),
		execute: async (toolCallId, params, signal, onUpdate, ctx) => {
			const input = params as { command: string; timeout?: number; unsandboxed?: boolean };

			if (input.unsandboxed === true) {
				if (!ctx.hasUI) {
					return errResult("pi-seatbelt: unsandboxed execution is blocked in non-interactive mode.");
				}
				const ok = await ctx.ui.confirm(
					"Run outside sandbox",
					`The agent wants to run this command outside the sandbox:\n\n$ ${input.command}\n\nAllow?`,
				);
				if (!ok) {
					return errResult("pi-seatbelt: user denied unsandboxed execution. Run it sandboxed instead.");
				}
				return await localDef.execute(toolCallId, input, signal, onUpdate, ctx);
			}

			if (!sandboxActive) {
				return await localDef.execute(toolCallId, input, signal, onUpdate, ctx);
			}

			if (blockMode || !sandOps) {
				return errResult(
					"pi-seatbelt: sandbox is on but sandbox-exec is unavailable or failed its smoke test, so this " +
						"command could not be run inside OR outside the sandbox. Fix the sandbox environment " +
						"(or /yolo to explicitly disable the sandbox for this session).",
				);
			}

			const sandboxedDef = createBashToolDefinition(cwd, { operations: sandOps });
			const result = await sandboxedDef.execute(toolCallId, input, signal, onUpdate, ctx);

			// Denial sniffing + hint.
			const { stdoutTail, stderrTail } = sandOps.getLastTail();
			const output = `${stdoutTail}\n${stderrTail}`;
			if (looksLikeSandboxDenial(null, stdoutTail, stderrTail)) {
				const suggestions = extractPaths(output);
				const allGranted = suggestions.length > 0 && suggestions.every((p) => isCovered(grants, "bash", path.resolve(cwd, expandTilde(p))));
				const hint = allGranted
					? `[pi-seatbelt] path${suggestions.length > 1 ? "s" : ""} ${suggestions.join(", ")} ${
							suggestions.length > 1 ? "are" : "is"
						} already granted but still failing — likely a prefix/file mismatch; report to the user before retrying.`
					: buildHint(output);
				result.content.push({ type: "text", text: hint } as const);
			}
			return result;
		},
	});

	// Grant tool.
	pi.registerTool({
		name: "grant",
		label: "Grant sandbox access",
		description:
			"Ask the user to grant filesystem access that the seatbelt sandbox denied. Pass the path " +
			"that showed up in the permission-denied output. The user can allow the path itself, an " +
			"ancestor prefix (whole session), or deny. After a grant, RERUN the denied command.",
		parameters: Type.Object({
			path: Type.String({ description: "Absolute path that was denied by the sandbox" }),
		}),
		execute: async (_toolCallId, params, _signal, _onUpdate, ctx) => {
			const grantOk = (text: string) => ({
				content: [{ type: "text", text } as const],
				details: undefined,
			});
			if (!ctx.hasUI) {
				return errResult("pi-seatbelt: grants require interactive pi; ask the user to run pi interactively and grant access themselves.");
			}
			let p = expandTilde(params.path.trim());
			p = path.resolve(ctx.cwd ?? cwd, p);
			// The denied path may not exist yet (a denied write never created
			// the file) — accept it when some ancestor exists; refuse only if
			// nothing on the chain exists (almost certainly a typo).
			let anchor = p;
			while (anchor !== "/" && !fs.existsSync(anchor)) anchor = path.dirname(anchor);
			if (anchor === "/" && !fs.existsSync("/")) {
				return errResult(`pi-seatbelt: "${p}" does not exist — the path is probably wrong. Re-read the command output and grant the path that was actually denied.`);
			}
			const entry = await askAccessDialog(ctx.ui, p, "bash");
			if (!entry) {
				return errResult(`pi-seatbelt: user denied access to ${p}. Do not ask again for it this session; find another way.`);
			}
			grants.push(entry);
			pi.appendEntry(GRANT_ENTRY, entry);
			return grantOk(
				`pi-seatbelt: granted ${entry.path}${entry.kind === "prefix" ? " (and everything under it)" : ""} for this session. Rerun the command now.`,
			);
		},
	});
}
