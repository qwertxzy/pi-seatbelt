/**
 * Sandbox-denial detection and grant hinting for pi-seatbelt.
 *
 * Deliberately loose detection: a false positive only costs one extra hint
 * line at the end of a failed result; a false negative means the agent
 * misses the grant flow entirely. Seatbelt denials surface as EPERM —
 * rendered by macOS tools as "Operation not permitted" (spike-verified,
 * uniform across cat/grep/head/file); Linux-style "Permission denied"
 * wording is kept for parity with pi-landrun's behavior on other shells.
 */

/** Exit codes we accept as plausible-sandbox failures: 1 (general), 126 (permission). */
const DENIAL_EXIT_CODES = new Set([1, 126]);

export function looksLikeSandboxDenial(
	exitCode: number | null,
	stdoutTail: string,
	stderrTail: string,
): boolean {
	if (exitCode === 0) return false;
	if (exitCode !== null && !DENIAL_EXIT_CODES.has(exitCode)) return false;
	const output = `${stdoutTail}\n${stderrTail}`;
	return /permission denied|operation not permitted|\beacces\b/i.test(output);
}

const MAX_SUGGESTED = 3;

/** Quoted absolute paths and ~/... tokens, in order of appearance. Exported for the entry's granted-check. */
export function extractPaths(output: string): string[] {
	const re = /(?:^|\s|['"(])((?:\/|~\/)[^\s'"#:|;&<>()[\]]+)/g;
	const seen = new Set<string>();
	const out: string[] = [];
	let m: RegExpExecArray | null;
	re.lastIndex = 0;
	while ((m = re.exec(output)) !== null) {
		let p = m[1].replace(/[.,;:!?)"'`]+$/, "");
		if (p === "" || p === "/") continue;
		if (seen.has(p)) continue;
		seen.add(p);
		out.push(p);
	}
	return out.slice(-MAX_SUGGESTED).reverse(); // most recent first — last denial is most relevant
}

export function buildHint(output: string): string {
	const paths = extractPaths(output);
	if (paths.length === 0) {
		return (
			"\n\n[pi-seatbelt] This command ran inside the seatbelt sandbox and hit filesystem " +
			"permissions. The output does not name a path — identify the denied path from the " +
			"output above, or run it with details, and call the grant tool with that path, " +
			"or rerun the command."
		);
	}
	const listed = paths.map((p) => `- suggested path: ${p}`).join("\n");
	return (
		"\n\n[pi-seatbelt] This command ran inside the seatbelt sandbox and hit filesystem " +
		"permissions. If one of these is what you need, call the grant tool with it,\n" +
		`${listed}\n` +
		"then rerun the command. If the path you need is not listed, identify it from the output above and grant it explicitly."
	);
}
