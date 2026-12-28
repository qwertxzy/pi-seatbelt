/**
 * Config loading for pi-seatbelt.
 *
 * Two levels, merged; project-local wins per field:
 *   - ~/.pi/agent/seatbelt.json   (global)
 *   - <cwd>/.pi/seatbelt.json     (project)
 *
 * Invalid JSON → that level is ignored and a warning recorded (callers
 * may surface loaded.warnings). Tilde in path values expands to $HOME.
 *
 * `envIgnore` is accepted for schema parity with pi-landrun but is a
 * no-op on macOS: Seatbelt children inherit the whole environment; there
 * is no per-variable filter (and none is needed — the sandbox bounds
 * filesystem and network, not env visibility within the user's own tree).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export interface SeatbeltConfig {
	enabled: boolean;
	extraReadPaths: string[];
	extraWritePaths: string[];
	envIgnore: string[];
	timeout: number;
}

export type LoadedConfig = SeatbeltConfig & { warnings: string[] };

export const defaults: SeatbeltConfig = {
	enabled: true,
	extraReadPaths: [],
	extraWritePaths: [],
	envIgnore: [],
	timeout: 600,
};

const FIELD_KEYS = ["enabled", "extraReadPaths", "extraWritePaths", "envIgnore", "timeout"] as const;
type FieldKey = (typeof FIELD_KEYS)[number];

function expandTilde(p: string): string {
	if (p === "~") return os.homedir();
	if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
	return p;
}

function readLevel(file: string, warnings: string[]): Partial<SeatbeltConfig> {
	let text: string;
	try {
		text = fs.readFileSync(file, "utf8");
	} catch {
		return {}; // missing file: fine
	}
	try {
		return JSON.parse(text) as Partial<SeatbeltConfig>;
	} catch (e) {
		warnings.push(`${file}: invalid JSON (${(e as Error).message}), ignoring this level`);
		return {};
	}
}

export async function loadSeatbeltConfig(cwd: string): Promise<LoadedConfig> {
	const warnings: string[] = [];
	const global = readLevel(path.join(os.homedir(), ".pi", "agent", "seatbelt.json"), warnings);
	const project = readLevel(path.join(cwd, ".pi", "seatbelt.json"), warnings);

	const merged = { ...defaults } as SeatbeltConfig;
	for (const key of FIELD_KEYS) {
		const value = project[key] ?? global[key];
		if (value !== undefined) (merged as Record<FieldKey, unknown>)[key] = value as never;
	}
	if (merged.timeout <= 0 || !Number.isFinite(merged.timeout)) {
		warnings.push(`invalid timeout ${merged.timeout}, using default`);
		merged.timeout = defaults.timeout;
	}
	merged.extraReadPaths = merged.extraReadPaths.map(expandTilde);
	merged.extraWritePaths = merged.extraWritePaths.map(expandTilde);

	return { ...merged, warnings };
}
