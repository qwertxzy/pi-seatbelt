/**
 * In-process e2e of the extension tool layer — no LLM, no TUI.
 * Loads the extension factory with a stub pi and drives bash/grant/read-gate
 * directly against real sandbox-exec. Skips when sandbox-exec unusable.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { smokeTestSandboxExec } from "../src/ops.ts";
import { GRANT_ENTRY, GATE_ENTRY } from "../src/access.ts";

let HAVE_SEATBELT = false;
try {
	smokeTestSandboxExec();
	HAVE_SEATBELT = true;
} catch {
	HAVE_SEATBELT = false;
}

// e2e cwd must be inside the sandbox policy: os.tmpdir() (/var/folders/…)
// is NOT; /private/tmp is.
function policyTmpdir(): string {
	return fs.mkdtempSync("/private/tmp/pi-seatbelt-e2e-");
}

type ToolDef = {
	name: string;
	execute: (id: string, params: unknown, signal?: unknown, onUpdate?: unknown, ctx?: unknown) => Promise<{ content: { type: string; text?: string }[]; isError?: boolean }>;
};

function textOf(r: { content: { text?: string }[] }): string {
	return r.content.map((c) => c.text ?? "").join("\n");
}

interface Harness {
	tools: Map<string, ToolDef>;
	commands: Map<string, { description?: string }>;
	entries: { type: string; customType?: string; data?: unknown }[];
	appended: { customType: string; data: unknown }[];
	handlers: Record<string, Array<(e: unknown, c: unknown) => Promise<unknown>>>;
	status: Record<string, string>;
	notify: { level: string; msg: string }[];
	runSessionStart: (ctx: Record<string, unknown>) => Promise<void>;
}

function makeHarness(sessionEntries: { type: string; customType?: string; data?: unknown }[] = []): Harness {
	const h: Harness = {
		tools: new Map(),
		commands: new Map(),
		entries: sessionEntries,
		appended: [],
		handlers: {},
		status: {},
		notify: [],
		runSessionStart: async () => {},
	};
	const pi = {
		cwd: process.cwd(),
		registerTool: (tool: ToolDef) => h.tools.set(tool.name, tool),
		registerCommand: (name: string, cmd: { description?: string }) => h.commands.set(name, cmd),
		on: (ev: string, fn: (e: unknown, c: unknown) => Promise<unknown>) => (h.handlers[ev] ??= []).push(fn),
		appendEntry: (customType: string, data: unknown) => h.appended.push({ customType, data }),
	};
	// @ts-expect-error stub pi is not the full ExtensionAPI
	const factoryPromise = import("../src/seatbelt.ts").then((m) => m.default(pi));
	h.runSessionStart = async (ctx: Record<string, unknown>) => {
		const factory = await factoryPromise;
		for (const fn of h.handlers["session_start"] ?? []) {
			await fn({}, ctx);
		}
	};
	void factoryPromise;
	return h;
}

function sessionCtx(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		...toolCtx(overrides),
	};
}

function toolCtx(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		ui: {
			notify: (msg: string, level: string) => h_notify(level, msg),
			setStatus: (k: string, v: string) => h_status(k, v),
			select: async () => undefined,
			input: async () => undefined,
			confirm: async () => false,
		},
		cwd: process.cwd(),
		hasUI: true,
		sessionManager: { getEntries: () => [], getSessionId: () => "e2e", getSessionFile: () => undefined },
		...overrides,
	};
}

// the harness above closes over module-level sinks via these hooks
let h_notify: (level: string, msg: string) => void = () => {};
let h_status: (k: string, v: string) => void = () => {};

function wireSinks(harness: Harness): void {
	h_notify = (level, msg) => harness.notify.push({ level, msg });
	h_status = (k, v) => { harness.status[k] = v; };
}

test("extension tool layer: sandbox tiers, grant flow, session store, fail-closed", { skip: !HAVE_SEATBELT }, async (t) => {
	const home = os.homedir();
	// outside-policy file: directly under $HOME (not .pi/.local/.cache/tmp)
	const outsideFile = path.join(home, "pi-seatbelt-e2e-outside.txt");
	fs.writeFileSync(outsideFile, "outside-secret");
	// outside dir + file for grant-prefix flow
	const grantDir = path.join(home, "pi-seatbelt-e2e-grant");
	fs.mkdirSync(grantDir, { recursive: true });
	const grantFile = path.join(grantDir, "data.txt");
	fs.writeFileSync(grantFile, "grant-me");
	const cwd = policyTmpdir();
	const gateTarget = path.join(grantDir, "data.txt");

	await t.test("session_start registers bash tool and sets status", async () => {
		const h = makeHarness();
		wireSinks(h);
		await h.runSessionStart(sessionCtx({ cwd }));
		assert.ok(h.tools.has("bash"));
		assert.ok(h.tools.has("grant"));
		assert.ok(h.commands.has("yolo"));
		assert.ok(h.commands.has("net"));
		assert.match(h.status["pi-seatbelt"] ?? "", /seatbelt/);
	});

	await t.test("bash runs sandboxed inside policy cwd", async () => {
		const h = makeHarness();
		wireSinks(h);
		await h.runSessionStart(sessionCtx({ cwd }));
		const bash = h.tools.get("bash")!;
		const r = await bash.execute("b1", { command: "echo hi" }, undefined, undefined, toolCtx({ cwd }));
		assert.equal(r.isError, undefined);
		assert.ok(textOf(r).includes("hi"));
	});

	await t.test("bash cat outside policy: denied with hint naming the path", async () => {
		const h = makeHarness();
		wireSinks(h);
		await h.runSessionStart(sessionCtx({ cwd }));
		const bash = h.tools.get("bash")!;
		const r = await bash.execute("b2", { command: `cat '${outsideFile}'` }, undefined, undefined, toolCtx({ cwd }));
		assert.equal(r.isError, true);
		const text = textOf(r);
		assert.ok(text.includes("[pi-seatbelt]"), text);
		assert.ok(text.includes(outsideFile), text);
	});

	await t.test("browse tier: ls outside policy succeeds", async () => {
		const h = makeHarness();
		wireSinks(h);
		await h.runSessionStart(sessionCtx({ cwd }));
		const bash = h.tools.get("bash")!;
		const r = await bash.execute("b3", { command: `ls '${grantDir}'` }, undefined, undefined, toolCtx({ cwd }));
		assert.equal(r.isError, undefined, textOf(r));
		assert.ok(textOf(r).includes("data.txt"));
	});

	await t.test("grant without UI refuses (never grants silently)", async () => {
		const h = makeHarness();
		wireSinks(h);
		await h.runSessionStart(sessionCtx({ cwd }));
		const grant = h.tools.get("grant")!;
		const r = await grant.execute("g1", { path: outsideFile }, undefined, undefined, toolCtx({ hasUI: false }));
		assert.equal(r.isError, true);
	});

	await t.test("grant with UI allow: persisted via appendEntry and applied to the sandbox", async () => {
		const h = makeHarness();
		wireSinks(h);
		await h.runSessionStart(sessionCtx({ cwd }));
		const grant = h.tools.get("grant")!;
		// ctx.ui.select returns the first option = "Allow <path> for this session"
		const uiAllow = {
			select: async (_title: string, options: string[]) => options[0],
			input: async () => undefined,
			confirm: async () => false,
			notify: () => {},
		};
		const r = await grant.execute("g2", { path: outsideFile }, undefined, undefined, toolCtx({ cwd, ui: uiAllow }));
		assert.equal(r.isError, undefined, textOf(r));
		assert.equal(h.appended.length, 1);
		assert.equal(h.appended[0].customType, GRANT_ENTRY);
		assert.deepEqual(h.appended[0].data, { tool: "bash", kind: "path", path: outsideFile });

		const bash = h.tools.get("bash")!;
		const rr = await bash.execute("b4", { command: `cat '${outsideFile}'` }, undefined, undefined, toolCtx({ hasUI: false, cwd }));
		assert.equal(rr.isError, undefined, textOf(rr));
		assert.ok(textOf(rr).includes("outside-secret"));
	});

	await t.test("session store: pre-seeded grants/gates restored on session_start, no re-prompt", async () => {
		const seeded = [
			{ type: "custom", customType: GRANT_ENTRY, data: { tool: "bash", kind: "prefix", path: grantDir } },
			{ type: "custom", customType: GATE_ENTRY, data: { tool: "read", kind: "path", path: gateTarget } },
		];
		const h = makeHarness(seeded);
		wireSinks(h);
		await h.runSessionStart(sessionCtx({ cwd, sessionManager: { getEntries: () => seeded } }));
		// gated read of the gate path with no UI must NOT be blocked (covered)
		const gateResult = await Promise.all(
			(h.handlers["tool_call"] ?? []).map((fn) =>
				fn({ toolName: "read", input: { path: gateTarget } }, { hasUI: false, cwd, ui: undefined }),
			),
		);
		const gateBlock = gateResult.find((r) => (r as { block?: boolean } | undefined)?.block);
		assert.equal(gateBlock, undefined, "covered read tool_call must not be gated");
		// sandboxed cat of the granted tree succeeds without any prompt
		const bash = h.tools.get("bash")!;
		const rr = await bash.execute("b5", { command: `cat '${gateTarget}'` }, undefined, undefined, toolCtx({ hasUI: false, cwd }));
		assert.equal(rr.isError, undefined, textOf(rr));
		assert.ok(textOf(rr).includes("grant-me"));
	});

	await t.test("fail-closed: unusable sandbox-exec blocks bash, never unsandboxed", async () => {
		const old = process.env.PI_SEATBELT_BIN;
		process.env.PI_SEATBELT_BIN = "/nonexistent/pi-seatbelt/sbx";
		try {
			const h = makeHarness();
			wireSinks(h);
			await h.runSessionStart(sessionCtx({ cwd }));
			const bash = h.tools.get("bash")!;
			const r = await bash.execute("b6", { command: "echo hi" }, undefined, undefined, toolCtx({ cwd }));
			assert.equal(r.isError, true);
			const text = textOf(r);
			assert.ok(text.includes("sandbox"), text);
			assert.ok(!text.includes("hi\n"), "must not contain the command output");
			assert.ok(!text.startsWith("hi"));
		} finally {
			if (old === undefined) delete process.env.PI_SEATBELT_BIN;
			else process.env.PI_SEATBELT_BIN = old;
		}
	});

	await t.test("unsandboxed without UI is blocked", async () => {
		const h = makeHarness();
		wireSinks(h);
		await h.runSessionStart(sessionCtx({ cwd }));
		const bash = h.tools.get("bash")!;
		const r = await bash.execute("b7", { command: "echo hi", unsandboxed: true }, undefined, undefined, toolCtx({ hasUI: false, cwd }));
		assert.equal(r.isError, true);
		assert.ok(textOf(r).includes("non-interactive"));
	});

	// cleanup
	fs.rmSync(cwd, { recursive: true, force: true });
	fs.rmSync(grantDir, { recursive: true, force: true });
	fs.rmSync(outsideFile, { force: true });
});
