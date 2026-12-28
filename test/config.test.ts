import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

// Module under test does not exist yet — these tests must FAIL first.
import { loadSeatbeltConfig, defaults } from "../src/config.ts";

function tmpdir(): string {
	return fs.mkdtempSync(path.join(os.tmpdir(), "seatbelt-cfg-"));
}

function writeJson(p: string, value: unknown): void {
	fs.mkdirSync(path.dirname(p), { recursive: true });
	fs.writeFileSync(p, JSON.stringify(value));
}

test("missing config files yield full defaults", async () => {
	const home = tmpdir();
	const cwd = tmpdir();
	const old = process.env.HOME;
	process.env.HOME = home;
	try {
		const loaded = await loadSeatbeltConfig(cwd);
		assert.deepEqual(loaded, {
			...defaults,
			warnings: [],
		});
	} finally {
		if (old === undefined) delete process.env.HOME;
		else process.env.HOME = old;
	}
});

test("project overrides one field, global another; project wins", async () => {
	const home = tmpdir();
	const cwd = tmpdir();
	writeJson(path.join(home, ".pi/agent/seatbelt.json"), { timeout: 300 });
	writeJson(path.join(cwd, ".pi/seatbelt.json"), { timeout: 42, extraWritePaths: ["/opt/x"] });
	const old = process.env.HOME;
	process.env.HOME = home;
	try {
		const loaded = await loadSeatbeltConfig(cwd);
		assert.equal(loaded.timeout, 42);
		assert.deepEqual(loaded.extraWritePaths, ["/opt/x"]);
		assert.equal(loaded.enabled, defaults.enabled); // untouched default
	} finally {
		if (old === undefined) delete process.env.HOME;
		else process.env.HOME = old;
	}
});

test("tilde in path values expands to $HOME", async () => {
	const home = tmpdir();
	const cwd = tmpdir();
	writeJson(path.join(home, ".pi/agent/seatbelt.json"), { extraReadPaths: ["~/data"], extraWritePaths: ["~/cache"] });
	const old = process.env.HOME;
	process.env.HOME = home;
	try {
		const loaded = await loadSeatbeltConfig(cwd);
		assert.deepEqual(loaded.extraReadPaths, [path.join(home, "data")]);
		assert.deepEqual(loaded.extraWritePaths, [path.join(home, "cache")]);
	} finally {
		if (old === undefined) delete process.env.HOME;
		else process.env.HOME = old;
	}
});

test("invalid project JSON keeps global values, records warning", async () => {
	const home = tmpdir();
	const cwd = tmpdir();
	writeJson(path.join(home, ".pi/agent/seatbelt.json"), { timeout: 99 });
	fs.mkdirSync(path.join(cwd, ".pi"), { recursive: true });
	fs.writeFileSync(path.join(cwd, ".pi/seatbelt.json"), "{ not json");
	const old = process.env.HOME;
	process.env.HOME = home;
	try {
		const loaded = await loadSeatbeltConfig(cwd);
		assert.equal(loaded.timeout, 99);
		assert.equal(loaded.warnings.length, 1);
		assert.match(loaded.warnings[0], /\.pi\/seatbelt\.json/);
	} finally {
		if (old === undefined) delete process.env.HOME;
		else process.env.HOME = old;
	}
});

test("invalid timeout warns and falls back to default 600", async () => {
	const home = tmpdir();
	const cwd = tmpdir();
	writeJson(path.join(cwd, ".pi/seatbelt.json"), { timeout: 0 });
	const old = process.env.HOME;
	process.env.HOME = home;
	try {
		const loaded = await loadSeatbeltConfig(cwd);
		assert.equal(loaded.timeout, defaults.timeout);
		assert.equal(loaded.warnings.length, 1);
		assert.match(loaded.warnings[0], /timeout/);
	} finally {
		if (old === undefined) delete process.env.HOME;
		else process.env.HOME = old;
	}
});

test("envIgnore strings are preserved verbatim", async () => {
	const home = tmpdir();
	const cwd = tmpdir();
	writeJson(path.join(home, ".pi/agent/seatbelt.json"), { envIgnore: ["^PI_", ".*_TOKEN$"] });
	const old = process.env.HOME;
	process.env.HOME = home;
	try {
		const loaded = await loadSeatbeltConfig(cwd);
		assert.deepEqual(loaded.envIgnore, ["^PI_", ".*_TOKEN$"]);
	} finally {
		if (old === undefined) delete process.env.HOME;
		else process.env.HOME = old;
	}
});
