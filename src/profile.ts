/**
 * SBPL profile builder for pi-seatbelt.
 *
 * The generated profile IS the security policy — the exact shape is pinned
 * by test/profile.test.ts and mirrors the approved spec
 * (docs/superpowers/specs/2026-12-28-pi-seatbelt-design.md):
 *
 *   - browse tier: file-read-metadata everywhere + directory listing via
 *     (vnode-type DIRECTORY) — listing/stat are free, content reads are not
 *   - read+exec baseline: system/toolchain subtrees (config-visible list)
 *   - read-write: cwd, tmp spellings, ~/.pi, ~/.local, extraWritePaths
 *   - grants: prefix → subpath, path → literal, in all three groups
 *   - network on: blanket allow; off: remote tcp+udp denied, unix kept
 *
 * Rule order matters: our rules come after (import "system.sb") so they
 * win (later rules take precedence in Seatbelt).
 */
import os from "node:os";
import type { SeatbeltConfig } from "./config.ts";

/** Read+exec baseline: system and toolchain trees runnable from PATH. */
export const SYSTEM_BASELINE: readonly string[] = [
	"/System",
	"/usr",
	"/bin",
	"/sbin",
	"/etc",
	"/private/etc",
	"/usr/share",
	"/private/var/db/dyld",
	"/private/var/db/timezone",
	"/opt/homebrew",
	"/nix",
	"/usr/local",
	"/System/Cryptexes",
	"/var/run/com.apple.security.cryptexd",
];

/** /dev nodes every command may need (redirects, RNG). */
const DEV_READ = ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"];

/** The always-on read-write entries of the policy (cwd, tmp spellings, pi/local state). */
const RW_TMP = ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp"];

/**
 * The built-in (always-on) policy for a given cwd/home, grouped by access.
 * Shared between buildProfile and the /grants report so the two can never
 * drift apart.
 */
export function builtinPolicyPaths(cwd: string, home: string): {
	rw: string[];
	rx: string[];
	r: string[];
	w: string[];
} {
	return {
		rw: [cwd, ...RW_TMP, `${home}/.pi`, `${home}/.local`],
		rx: [...SYSTEM_BASELINE],
		r: DEV_READ.filter((p) => p !== "/dev/null"),
		w: ["/dev/null"],
	};
}

/** Always double-quote; escape backslash first, then quotes. */
export function sbplQuote(p: string): string {
	return `"${p.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

export type Grant = { kind: "path" | "prefix"; path: string };

function grantFilter(g: Grant): string {
	return g.kind === "prefix" ? `(subpath ${sbplQuote(g.path)})` : `(literal ${sbplQuote(g.path)})`;
}

/** Grants at or under /dev are refused (SIP already protects /System). */
function usableGrants(grants: readonly Grant[]): Grant[] {
	return grants.filter((g) => g.path !== "/dev" && !g.path.startsWith("/dev/"));
}

function subpaths(paths: readonly string[]): string {
	return paths.map((p) => `(subpath ${sbplQuote(p)})`).join(" ");
}

function literals(paths: readonly string[]): string {
	return paths.map((p) => `(literal ${sbplQuote(p)})`).join(" ");
}

export function buildProfile(
	cfg: SeatbeltConfig,
	cwd: string,
	grants: readonly Grant[] = [],
	opts: { netAllowed: boolean },
	home: string = os.homedir(),
): string {
	const grantsUsable = usableGrants(grants);
	const grantRead = grantsUsable.map(grantFilter);
	const grantWriteExec = grantsUsable.map(grantFilter);

	// read-write set: cwd, both tmp spellings, pi + local state dirs, extras
	const builtin = builtinPolicyPaths(cwd, home);
	const rw = [...builtin.rw, ...cfg.extraWritePaths];

	const readDataGroup = [
		subpaths(SYSTEM_BASELINE),
		literals(DEV_READ),
		subpaths(rw),
		subpaths(cfg.extraReadPaths),
		...grantRead,
	]
		.filter((part) => part !== "")
		.join(" ");
	const writeGroup = [subpaths(rw), ...grantWriteExec].filter((part) => part !== "").join(" ");
	const execGroup = [subpaths(SYSTEM_BASELINE), subpaths(rw), ...grantWriteExec]
		.filter((part) => part !== "")
		.join(" ");

	const netLines = opts.netAllowed
		? ["(allow network-outbound)", "(allow network-inbound)"]
		: ["(deny network-outbound (remote tcp))", "(deny network-outbound (remote udp))"];

	return [
		"(version 1)",
		"(deny default)",
		'(import "system.sb")',
		"(allow file-read-metadata)",
		"(allow file-read-data (vnode-type DIRECTORY))",
		`(allow file-read-data ${readDataGroup})`,
		`(allow file-write* ${writeGroup})`,
		'(allow file-write* (literal "/dev/null"))',
		`(allow process-exec* ${execGroup})`,
		"(allow process-fork)",
		...netLines,
	].join("\n");
}
