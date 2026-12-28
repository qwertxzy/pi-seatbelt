import { test } from "node:test";
import assert from "node:assert/strict";
import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import { defaults } from "../src/config.ts";
import { fileGateReason, isCovered, restoreAccess, GRANT_ENTRY, GATE_ENTRY, type AccessEntry } from "../src/access.ts";

function withHome<T>(fn: () => T): T {
	const home = fs.mkdtempSync(path.join(os.tmpdir(), "seatbelt-acc-"));
	const old = process.env.HOME;
	process.env.HOME = home;
	try {
		return fn();
	} finally {
		if (old === undefined) delete process.env.HOME;
		else process.env.HOME = old;
	}
}

test("read gate: outside content path flagged, /etc baseline allowed, extraReadPaths honored", () => {
	withHome(() => {
		const home = os.homedir();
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

test("write gate: tmp spellings and ~/.pi allowed, other home paths flagged unless extraWritePaths", () => {
	withHome(() => {
		const home = os.homedir();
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

test("browse tier does not unlock the read tool: arbitrary outside dir still flagged", () => {
	withHome(() => {
		assert.equal(fileGateReason("read", "/Users/someone/else/file.txt", "/tmp/wk", defaults), "/Users/someone/else/file.txt");
	});
});

test("line suffix stripped, tilde expanded, relative paths resolved against cwd", () => {
	withHome(() => {
		const home = os.homedir();
		assert.equal(fileGateReason("read", "~/x.ts:12", "/tmp/wk", defaults), path.join(home, "x.ts"));
		// a relative escape only gets flagged when the cwd itself sits outside
		// the policy (the realistic case); from /tmp/wk it stays inside /tmp
		const proj = path.join(os.homedir(), "project");
		assert.equal(fileGateReason("read", "../outside.txt", proj, defaults), path.join(os.homedir(), "outside.txt"));
		assert.equal(fileGateReason("read", "/tmp/wk/inside.txt", "/tmp/wk", defaults), null);
	});
});

test("dev allowlist files pass the gate", () => {
	withHome(() => {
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
