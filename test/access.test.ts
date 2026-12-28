import { test } from "node:test";
import assert from "node:assert/strict";
import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import { defaults } from "../src/config.ts";
import {
	askAccessDialog,
	fileGateReason,
	formatGrantReport,
	isCovered,
	restoreAccess,
	GRANT_ENTRY,
	GATE_ENTRY,
	type AccessEntry,
} from "../src/access.ts";
import { fileURLToPath } from "node:url";

const pkgRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

async function withHome<T>(fn: (home: string) => T | Promise<T>): Promise<T> {
	// fake HOME must sit OUTSIDE the sandbox policy even when TMPDIR points
	// inside it (sandboxed dev runs set TMPDIR=/private/tmp): use repo-local
	// scratch — writable from the session cwd tree, not a policy dir
	const home = fs.mkdtempSync(path.join(pkgRoot, ".tmp", "home-"));
	const old = process.env.HOME;
	process.env.HOME = home;
	try {
		return await fn(home);
	} finally {
		if (old === undefined) delete process.env.HOME;
		else process.env.HOME = old;
	}
}

test("read gate: outside content path flagged, /etc baseline allowed, extraReadPaths honored", async () => {
	await withHome((home) => {
		assert.equal(fileGateReason("read", "~/secrets.txt", "/tmp/wk", defaults), path.join(home, "secrets.txt"));
		assert.equal(fileGateReason("read", "/etc/hosts", "/tmp/wk", defaults), null);
		// production always passes the LOADED config, whose paths are already
		// tilde-expanded by loadSeatbeltConfig
		assert.equal(
			fileGateReason("read", "~/.zshrc", "/tmp/wk", { ...defaults, extraReadPaths: [path.join(home, ".zshrc")] }),
			null,
		);
	});
});

test("write gate: tmp spellings and ~/.pi allowed, other home paths flagged unless extraWritePaths", async () => {
	await withHome((home) => {
		assert.equal(fileGateReason("write", "/private/tmp/x", "/tmp/wk", defaults), null);
		assert.equal(fileGateReason("write", "/tmp/x", "/tmp/wk", defaults), null);
		assert.equal(fileGateReason("write", "~/.pi/agent/foo.json", "/tmp/wk", defaults), null);
		assert.equal(fileGateReason("write", "~/notes.txt", "/tmp/wk", defaults), path.join(home, "notes.txt"));
		assert.equal(
			fileGateReason("write", "~/notes.txt", "/tmp/wk", { ...defaults, extraWritePaths: [path.join(home, "notes.txt")] }),
			null,
		);
	});
});

test("browse tier does not unlock the read tool: arbitrary outside dir still flagged", async () => {
	await withHome((_home) => {
		assert.equal(fileGateReason("read", "/Users/someone/else/file.txt", "/tmp/wk", defaults), "/Users/someone/else/file.txt");
	});
});

test("line suffix stripped, tilde expanded, relative paths resolved against cwd", async () => {
	await withHome((home) => {
		assert.equal(fileGateReason("read", "~/x.ts:12", "/tmp/wk", defaults), path.join(home, "x.ts"));
		// a relative escape only gets flagged when the cwd itself sits outside
		// the policy (the realistic case); from /tmp/wk it stays inside /tmp
		const proj = path.join(os.homedir(), "project");
		assert.equal(fileGateReason("read", "../outside.txt", proj, defaults), path.join(os.homedir(), "outside.txt"));
		assert.equal(fileGateReason("read", "/tmp/wk/inside.txt", "/tmp/wk", defaults), null);
	});
});

test("dev allowlist files pass the gate", async () => {
	await withHome((_home) => {
		for (const p of ["/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/tty"]) {
			assert.equal(fileGateReason("write", p, "/tmp/wk", defaults), null, p);
		}
	});
});

test("isCovered: tool-scoped, exact for path kind, subtree for prefix, trailing slash tolerated", () => {
	const entries: AccessEntry[] = [
		{ tool: "read", kind: "path", path: "/a/f" },
		{ tool: "write", kind: "prefix", path: "/b" },
	];
	assert.equal(isCovered(entries, "read", "/a/f"), true);
	assert.equal(isCovered(entries, "write", "/a/f"), false);
	assert.equal(isCovered(entries, "read", "/a/f/other"), false);
	assert.equal(isCovered(entries, "write", "/b/c/d"), true);
	assert.equal(isCovered(entries, "write", "/b"), true);
	const slash: AccessEntry[] = [{ tool: "read", kind: "prefix", path: "/b/" }];
	assert.equal(isCovered(slash, "read", "/b/c"), true);
});

test("restoreAccess splits grant/gate custom entries, validates, dedupes, preserves order", () => {
	const ok1 = { tool: "bash", kind: "prefix", path: "/a/b" };
	const ok2 = { tool: "read", kind: "path", path: "/c/f" };
	const entries = [
		{ type: "message", data: {} },
		{ type: "custom", customType: GRANT_ENTRY, data: ok1 },
		{ type: "custom", customType: "other-ext", data: ok1 },
		{ type: "custom", customType: GATE_ENTRY, data: ok2 },
		{ type: "custom", customType: GRANT_ENTRY, data: { tool: "bash", kind: "prefix", path: "/a/b" } }, // dup
		{ type: "custom", customType: GRANT_ENTRY, data: { tool: "bash", kind: "relative", path: "/x" } }, // bad kind
		{ type: "custom", customType: GRANT_ENTRY, data: { tool: "bash", kind: "path", path: "not/absolute" } }, // not abs
		{ type: "custom", customType: GRANT_ENTRY, data: { kind: "path", path: "/y" } }, // missing tool
		{ type: "custom", customType: GRANT_ENTRY }, // missing data
	];
	const restored = restoreAccess(entries);
	assert.deepEqual(restored.grants, [{ tool: "bash", kind: "prefix", path: "/a/b" }]);
	assert.deepEqual(restored.gates, [{ tool: "read", kind: "path", path: "/c/f" }]);
});

test("restoreAccess preserves multi-entry order within each list", () => {
	const entries = [
		{ type: "custom", customType: GRANT_ENTRY, data: { tool: "bash", kind: "prefix", path: "/one" } },
		{ type: "custom", customType: GRANT_ENTRY, data: { tool: "bash", kind: "path", path: "/two" } },
	];
	const restored = restoreAccess(entries);
	assert.deepEqual(restored.grants.map((e) => e.path), ["/one", "/two"]);
});

test("askAccessDialog: quick grant is option 1 and never opens an editor", async () => {
	await withHome(async (_home) => {
		const target = path.join(os.homedir(), "x.txt");
		const ui = {
			select: async (_t: string, options: string[]) => {
				assert.deepEqual(options, [
					`Allow ${target} for this session`,
					"Allow a prefix for this session",
					"Deny",
				]);
				return options[0];
			},
			editor: async () => {
				throw new Error("editor must not open for the quick grant");
			},
		};
		const entry = await askAccessDialog(ui, target, "bash");
		assert.deepEqual(entry, { tool: "bash", kind: "path", path: target });
	});
});

test("askAccessDialog: prefix option opens an editor PRE-FILLED with the asked path; edited value becomes the prefix", async () => {
	await withHome(async (home) => {
		const target = path.join(home, "sub", "x.txt");
		const ui = {
			select: async (_t: string, options: string[]) => options[1],
			editor: async (_title: string, prefill?: string) => {
				assert.equal(prefill, target, "editor must be pre-filled with the asked path");
				return path.join(home, "sub"); // user trimmed the filename off
			},
		};
		const entry = await askAccessDialog(ui, target, "bash");
		assert.deepEqual(entry, { tool: "bash", kind: "prefix", path: path.join(home, "sub") });
	});
});

test("askAccessDialog: prefix editor tilde input expands; empty or cancelled edit grants nothing", async () => {
	await withHome(async (home) => {
		const target = path.join(home, "x.txt");
		const tildeUi = {
			select: async (_t: string, options: string[]) => options[1],
			editor: async () => "~/granted-dir",
		};
		assert.deepEqual(await askAccessDialog(tildeUi, target, "bash"), {
			tool: "bash", kind: "prefix", path: path.join(home, "granted-dir"),
		});
		const emptyUi = {
			select: async (_t: string, options: string[]) => options[1],
			editor: async () => "   ",
		};
		assert.equal(await askAccessDialog(emptyUi, target, "bash"), undefined);
		const cancelUi = {
			select: async (_t: string, options: string[]) => options[1],
			editor: async () => undefined,
		};
		assert.equal(await askAccessDialog(cancelUi, target, "bash"), undefined);
	});
});

test("askAccessDialog: deny and abort grant nothing", async () => {
	await withHome(async (_home) => {
		const target = path.join(os.homedir(), "x.txt");
		const denyUi = { select: async (_t: string, o: string[]) => o.find((x) => x === "Deny"), editor: async () => undefined };
		assert.equal(await askAccessDialog(denyUi, target, "bash"), undefined);
		const abortUi = { select: async () => undefined, editor: async () => undefined };
		assert.equal(await askAccessDialog(abortUi, target, "bash"), undefined);
	});
});

test("formatGrantReport: groups grants by origin (builtin, config, interactive)", async () => {
	await withHome(async (home) => {
		const cwd = "/tmp/wk";
		const report = formatGrantReport({
			cwd,
			home,
			cfg: { ...defaults, extraReadPaths: ["/data/ro"], extraWritePaths: ["/data/rw"] },
			grants: [{ tool: "bash", kind: "prefix", path: "/Users/leopu" }],
			gates: [{ tool: "read", kind: "path", path: "/Users/leopu/.zprofile" }],
			sandboxActive: true,
			netAllowed: true,
		});
		// status line
		assert.match(report, /sandbox on/);
		assert.match(report, /network allowed/);
		// builtin group: cwd, tmp spellings, pi/local, baseline, dev nodes, browse
		assert.match(report, /builtin/);
		assert.match(report, new RegExp(`rw\\s+${cwd} \\(cwd\\)`));
		assert.match(report, /\/private\/var\/tmp/);
		assert.match(report, new RegExp(`${home}\/\\.pi`));
		assert.match(report, /rx\s+\/System/);
		assert.match(report, /w\s+\/dev\/null/);
		assert.match(report, /r\s+\/dev\/zero/);
		assert.match(report, /browse/);
		// config group
		assert.match(report, /config/);
		assert.match(report, /r\s+\/data\/ro/);
		assert.match(report, /rw\s+\/data\/rw/);
		// interactive group: sandbox grants and tool-scoped gate approvals
		assert.match(report, /interactive/);
		assert.match(report, /rw\s+\/Users\/leopu \(prefix\)\s+\[bash sandbox\]/);
		assert.match(report, /r\s+\/Users\/leopu\/\.zprofile \(path\)\s+\[read tool gate\]/);
	});
});

test("formatGrantReport: omits empty groups, shows yolo/net-off/blocked states", () => {
	const base = {
		cwd: "/tmp/wk",
		home: "/Users/u",
		cfg: { ...defaults },
		grants: [],
		gates: [],
		sandboxActive: false,
		netAllowed: true,
	};
	const yolo = formatGrantReport({ ...base });
	assert.match(yolo, /yolo/);
	assert.ok(!/config \(seatbelt\.json\)/.test(yolo), "empty config group must be omitted");
	assert.ok(!/interactive/.test(yolo), "empty interactive group must be omitted");

	const netOff = formatGrantReport({ ...base, sandboxActive: true, netAllowed: false });
	assert.match(netOff, /network restricted/);

	const blocked = formatGrantReport({ ...base, sandboxActive: true, blocked: true });
	assert.match(blocked, /blocked/);
});
