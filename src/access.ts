/**
 * Access model for pi-seatbelt: the file-tool gate and the session-grant
 * store.
 *
 * The gate mirrors the sandbox's content-read/write tiers for pi's own
 * read/write/edit tools (which run in-process, outside the sandbox). The
 * sandbox's browse tier (listing/stat everywhere) deliberately does NOT
 * apply here: the read tool reads file contents.
 *
 * Approved accesses are persisted into the pi session via pi.appendEntry
 * with customTypes GRANT_ENTRY / GATE_ENTRY so /resume, fork, and reload
 * restore them without re-prompting (restoreAccess).
 */
import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import { builtinPolicyPaths, SYSTEM_BASELINE } from "./profile.ts";
import type { SeatbeltConfig } from "./config.ts";

// Outside-cwd locations considered harmless for the file-tool gate
// (ported from the retired workspace-guard via pi-landrun).
const OUTSIDE_ALLOWLIST = [
	"/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/tty",
];

// Read-write set of the sandbox policy (minus cwd, which is always fine).
const WRITE_BASES = [
	"/tmp",
	"/private/tmp",
	"/var/tmp",
	"/private/var/tmp",
];

export type AccessEntry = { tool: string; kind: "path" | "prefix"; path: string };

/** Session-store customTypes for pi.appendEntry persistence. */
export const GRANT_ENTRY = "pi-seatbelt-grant";
export const GATE_ENTRY = "pi-seatbelt-gate";

function isInside(root: string, candidate: string): boolean {
	const rel = path.relative(root, candidate);
	return rel === "" || (!rel.startsWith("../") && rel !== ".." && !path.isAbsolute(rel));
}

function expandTilde(p: string): string {
	if (p === "~") return os.homedir();
	if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
	return p;
}

export function fileGateReason(
	tool: string,
	rawPath: string,
	cwd: string,
	cfg: Pick<SeatbeltConfig, "extraReadPaths" | "extraWritePaths"> = {
		extraReadPaths: [],
		extraWritePaths: [],
	},
): string | null {
	let p = String(rawPath ?? "").trim().replace(/:\d+$/, "");
	if (p === "") return null;
	p = expandTilde(p);
	const resolved = path.resolve(cwd, p);
	if (isInside(cwd, resolved)) return null;
	const bases = [...WRITE_BASES, `${os.homedir()}/.pi`, `${os.homedir()}/.local`, ...OUTSIDE_ALLOWLIST];
	// reads additionally skip the sandbox's read baseline + extraReadPaths;
	// writes skip extraWritePaths. The browse tier is NOT a content-read pass.
	if (tool === "read") bases.push(...SYSTEM_BASELINE, ...cfg.extraReadPaths);
	else bases.push(...cfg.extraWritePaths);
	for (const base of bases) {
		if (resolved === base || resolved.startsWith(base + "/")) return null;
	}
	return resolved;
}

/** True when the entry list covers the resolved path for this tool. */
export function isCovered(entries: readonly AccessEntry[], tool: string, resolved: string): boolean {
	return entries.some(
		(e) =>
			e.tool === tool &&
			(resolved === e.path ||
				(e.kind === "prefix" && resolved.startsWith(e.path.endsWith("/") ? e.path : e.path + "/"))),
	);
}

/** Minimal UI surface askAccessDialog needs (subset of pi's ExtensionUIContext). */
export type AccessDialogUi = {
	select(title: string, options: string[]): Promise<string | undefined>;
	editor(title: string, prefill?: string): Promise<string | undefined>;
};

/**
 * The shared access dialog — three options, one Enter each:
 *   1. "Allow <path> for this session" — granted, no editor (default, Enter)
 *   2. "Allow a prefix for this session" — opens an editor PRE-FILLED with the
 *      asked path; the user edits it (e.g. trims to a directory) and presses
 *      Enter to grant that prefix. Esc/empty cancels.
 *   3. "Deny"
 * Returns an AccessEntry owned by tool, or undefined on deny/abort.
 */
export async function askAccessDialog(
	ui: AccessDialogUi,
	basePath: string,
	ownerTool: string,
): Promise<AccessEntry | undefined> {
	const quick = `Allow ${basePath} for this session`;
	const prefixOption = "Allow a prefix for this session";
	const choice = await ui.select("Access outside sandbox", [quick, prefixOption, "Deny"]);
	if (!choice || choice === "Deny") return undefined;
	if (choice === quick) return { tool: ownerTool, kind: "path", path: basePath };
	if (choice === prefixOption) {
		// editor pre-fills and is editable; Enter submits, Esc cancels (undefined)
		const entered = await ui.editor("Prefix to allow for this session", basePath);
		const firstLine = entered?.split("\n").find((l) => l.trim() !== "") ?? "";
		if (firstLine.trim() === "") return undefined;
		return { tool: ownerTool, kind: "prefix", path: path.resolve(expandTilde(firstLine.trim())) };
	}
	return undefined;
}

function parseEntry(data: unknown): AccessEntry | undefined {
	if (typeof data !== "object" || data === null) return undefined;
	const d = data as Record<string, unknown>;
	if (typeof d.tool !== "string" || d.tool === "") return undefined;
	if (d.kind !== "path" && d.kind !== "prefix") return undefined;
	if (typeof d.path !== "string" || !path.isAbsolute(d.path)) return undefined;
	return { tool: d.tool, kind: d.kind, path: d.path };
}

/**
 * Rebuild the grants (bash sandbox) and gate approvals (file tools) from a
 * session's entry list. Malformed or foreign entries are ignored; exact
 * duplicates are deduped; order is preserved.
 */
export function restoreAccess(
	entries: readonly { type: string; customType?: string; data?: unknown }[],
): { grants: AccessEntry[]; gates: AccessEntry[] } {
	const grants: AccessEntry[] = [];
	const gates: AccessEntry[] = [];
	const seen = new Set<string>();
	for (const entry of entries) {
		if (entry.type !== "custom") continue;
		if (entry.customType !== GRANT_ENTRY && entry.customType !== GATE_ENTRY) continue;
		const parsed = parseEntry(entry.data);
		if (!parsed) continue;
		const key = `${entry.customType}|${parsed.tool}|${parsed.kind}|${parsed.path}`;
		if (seen.has(key)) continue;
		seen.add(key);
		(entry.customType === GRANT_ENTRY ? grants : gates).push(parsed);
	}
	return { grants, gates };
}

export interface GrantReportOptions {
	cwd: string;
	home: string;
	cfg: Pick<SeatbeltConfig, "extraReadPaths" | "extraWritePaths">;
	grants: readonly AccessEntry[];
	gates: readonly AccessEntry[];
	sandboxActive: boolean;
	netAllowed: boolean;
	blocked?: boolean;
}

function accessTag(kind: "path" | "prefix"): string {
	return kind === "prefix" ? "prefix" : "path";
}

/**
 * Human-readable report of every filesystem grant for the current session,
 * grouped by where it comes from: builtin policy, config file, or interactive
 * approvals (grant tool + file-tool gate). Powers /grants.
 */
export function formatGrantReport(opts: GrantReportOptions): string {
	const { cwd, home, cfg, grants, gates, sandboxActive, netAllowed } = opts;
	const lines: string[] = [];

	let state: string;
	if (!sandboxActive) state = "🔓 yolo — sandbox disabled";
	else if (opts.blocked) state = "🚫 blocked — sandbox-exec unavailable";
	else state = `🔒 sandbox on · ${netAllowed ? "network allowed" : "network restricted (remote TCP+UDP denied)"}`;
	lines.push(`seatbelt: ${state}`);

	const builtin = builtinPolicyPaths(cwd, home);
	lines.push("", "builtin policy (always on):");
	lines.push(`  rw   ${cwd} (cwd)`);
	lines.push(`  rw   ${builtin.rw.slice(1).join(" ")}`);
	lines.push(`  rx   ${builtin.rx.join(" ")}`);
	lines.push(`  w    ${builtin.w.join(" ")}`);
	lines.push(`  r    ${builtin.r.join(" ")}`);
	lines.push("  r*   browse everywhere: stat + directory listing (content reads stay gated)");

	if (cfg.extraReadPaths.length > 0 || cfg.extraWritePaths.length > 0) {
		lines.push("", "config (seatbelt.json):");
		if (cfg.extraReadPaths.length > 0) lines.push(`  r    ${cfg.extraReadPaths.join(" ")}`);
		if (cfg.extraWritePaths.length > 0) lines.push(`  rw   ${cfg.extraWritePaths.join(" ")}`);
	}

	if (grants.length > 0 || gates.length > 0) {
		lines.push("", "interactive (this session):");
		for (const g of grants) {
			lines.push(`  rw   ${g.path} (${accessTag(g.kind)})  [bash sandbox]`);
		}
		for (const g of gates) {
			lines.push(`  r    ${g.path} (${accessTag(g.kind)})  [${g.tool} tool gate]`);
		}
	}

	return lines.join("\n");
}
