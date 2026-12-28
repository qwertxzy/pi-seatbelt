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
import { GRANT_ENTRY, GATE_ENTRY, type AccessEntry } from "../src/access.ts";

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

function deferred<T>(): { promise: Promise<T>; resolve: (v: T) => void; reject: (e: unknown) => void } {
	let resolve!: (v: T) => void;
	let reject!: (e: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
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
	const outsideWriteFile = path.join(home, "pi-seatbelt-e2e-write.txt");
	try { fs.rmSync(outsideWriteFile, { force: true }); } catch { /* ignore */ }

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

	await t.test("grant dialog: quick path, one-Enter folder prefix, custom-prefix input only on demand", async () => {
		const h = makeHarness();
		wireSinks(h);
		await h.runSessionStart(sessionCtx({ cwd }));
		const grant = h.tools.get("grant")!;

		// file target: second option is its folder as a prefix; picking it is one Enter
		let seenOptions: string[] | undefined;
		const uiFolder = {
			select: async (_t: string, options: string[]) => {
				seenOptions = options;
				return options.find((o) => o.startsWith("Allow its folder") || o.includes("everything under it")) ?? options[0];
			},
			input: async () => {
				throw new Error("input must not be shown for the folder option");
			},
			confirm: async () => false,
			notify: () => {},
		};
		const fileTarget = path.join(home, "pi-seatbelt-e2e-notexist.txt");
		const gFolder = await grant.execute("g4", { path: fileTarget }, undefined, undefined, toolCtx({ cwd, ui: uiFolder }));
		assert.equal(gFolder.isError, undefined, textOf(gFolder));
		assert.ok(seenOptions, "select was called");
		assert.equal(seenOptions![0], `Allow ${fileTarget} for this session`);
		assert.ok(seenOptions!.some((o) => o === `Allow its folder ${home} for this session`), JSON.stringify(seenOptions));
		assert.ok(seenOptions!.includes("Allow a custom prefix for this session"));
		assert.ok(seenOptions!.includes("Deny"));
		assert.ok(h.appended.some((a) => a.customType === GRANT_ENTRY && (a.data as AccessEntry).kind === "prefix" && (a.data as AccessEntry).path === home));

		// directory target: second option is the dir itself as a subtree prefix
		const uiDir = {
			select: async (_t: string, options: string[]) => options.find((o) => o.includes("everything under it")) ?? options[0],
			input: async () => undefined,
			confirm: async () => false,
			notify: () => {},
		};
		const gDir = await grant.execute("g5", { path: grantDir }, undefined, undefined, toolCtx({ cwd, ui: uiDir }));
		assert.equal(gDir.isError, undefined, textOf(gDir));
		assert.ok(h.appended.some((a) => a.customType === GRANT_ENTRY && (a.data as AccessEntry).kind === "prefix" && (a.data as AccessEntry).path === grantDir));

		// custom prefix: input only shown for the custom option
		const uiCustom = {
			select: async (_t: string, options: string[]) => options.find((o) => o.startsWith("Allow a custom prefix")) ?? options[0],
			input: async (_title: string, placeholder?: string) => placeholder ?? "",
			confirm: async () => false,
			notify: () => {},
		};
		const gCustom = await grant.execute("g6", { path: fileTarget }, undefined, undefined, toolCtx({ cwd, ui: uiCustom }));
		assert.equal(gCustom.isError, undefined, textOf(gCustom));
		assert.ok(h.appended.some((a) => a.customType === GRANT_ENTRY && (a.data as AccessEntry).kind === "prefix" && (a.data as AccessEntry).path === home));

		// quick grant: first option returns without any input call
		const uiQuick = {
			select: async (_t: string, options: string[]) => options[0],
			input: async () => {
				throw new Error("input must not be shown for the quick grant");
			},
			confirm: async () => false,
			notify: () => {},
		};
		const gQuick = await grant.execute("g7", { path: fileTarget }, undefined, undefined, toolCtx({ cwd, ui: uiQuick }));
		assert.equal(gQuick.isError, undefined, textOf(gQuick));
		assert.ok(h.appended.some((a) => a.customType === GRANT_ENTRY && (a.data as AccessEntry).kind === "path" && (a.data as AccessEntry).path === fileTarget));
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

	await t.test("write-gating: outside write denied, grant path allows exact rewrite", async () => {
		const h = makeHarness();
		wireSinks(h);
		await h.runSessionStart(sessionCtx({ cwd }));
		const bash = h.tools.get("bash")!;
		const denied = await bash.execute("w1", { command: `echo x > '${outsideWriteFile}'` }, undefined, undefined, toolCtx({ cwd }));
		assert.equal(denied.isError, true, textOf(denied));
		// grant the exact path via the dialog (first option = allow path)
		const grant = h.tools.get("grant")!;
		const uiAllow = {
			select: async (_t: string, options: string[]) => options[0],
			input: async () => undefined,
			confirm: async () => false,
			notify: () => {},
		};
		const g = await grant.execute("g3", { path: outsideWriteFile }, undefined, undefined, toolCtx({ cwd, ui: uiAllow }));
		assert.equal(g.isError, undefined, textOf(g));
		const ok = await bash.execute("w2", { command: `echo x > '${outsideWriteFile}' && cat '${outsideWriteFile}'` }, undefined, undefined, toolCtx({ hasUI: false, cwd }));
		assert.equal(ok.isError, undefined, textOf(ok));
		assert.ok(textOf(ok).includes("x"));
	});

	await t.test("net off blocks loopback TCP, net on restores; unix socket still connects", async () => {
		const h = makeHarness();
		wireSinks(h);
		await h.runSessionStart(sessionCtx({ cwd }));
		const bash = h.tools.get("bash")!;
		const net = h.commands.get("net") as unknown as { handler: (args: string, ctx: unknown) => Promise<void> };
		const http = await import("node:http");
		const server = http.createServer((_req, res) => res.end("net-ok-body"));
		await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
		const port = (server.address() as { port: number }).port;
		try {
			await net.handler("off", toolCtx({ cwd }));
			const blocked = await bash.execute("n1", { command: `curl -s --max-time 5 http://127.0.0.1:${port}/` }, undefined, undefined, toolCtx({ cwd }));
			assert.equal(blocked.isError, true, `expected TCP blocked, got: ${textOf(blocked)}`);
			await net.handler("on", toolCtx({ cwd }));
			const allowed = await bash.execute("n2", { command: `curl -s --max-time 5 http://127.0.0.1:${port}/` }, undefined, undefined, toolCtx({ cwd }));
			assert.equal(allowed.isError, undefined, textOf(allowed));
			assert.ok(textOf(allowed).includes("net-ok-body"));

			// unix sockets survive net off — probe with a hard timeout so a
			// failed child can never leak and hang the runner
			const netMod = await import("node:net");
			const sockPath = path.join(cwd, "e2e.sock");
			const gotPing = deferred<void>();
			const uds = netMod.createServer((s) => {
				s.on("data", (d) => {
					if (d.toString().includes("ping")) gotPing.resolve();
				});
			});
			await new Promise<void>((res) => uds.listen(sockPath, () => res()));
			try {
				const probe = await bash.execute("n3", {
					command: `node -e 'const net=require("node:net");const s=net.connect(process.argv[1]);s.on("connect",()=>{s.write("ping");s.end();setTimeout(()=>process.exit(0),300)});s.on("error",()=>process.exit(1))' '${sockPath}'`,
					timeout: 10,
				}, undefined, undefined, toolCtx({ cwd }));
				assert.equal(probe.isError, undefined, `unix-socket probe failed: ${textOf(probe)}`);
				await Promise.race([
					gotPing.promise,
					new Promise((_, rej) => setTimeout(() => rej(new Error("server never received ping")), 3000)),
				]);
			} finally {
				uds.close();
				try { fs.rmSync(sockPath, { force: true }); } catch { /* ignore */ }
			}
		} finally {
			server.close();
		}
	});

	await t.test("cwd with a space works end-to-end", async () => {
		const spaceCwd = "/private/tmp/pi seatbelt dir";
		fs.mkdirSync(spaceCwd, { recursive: true });
		try {
			const h = makeHarness();
			wireSinks(h);
			await h.runSessionStart(sessionCtx({ cwd: spaceCwd }));
			const bash = h.tools.get("bash")!;
			const r = await bash.execute("s1", { command: "echo space-ok > out.txt && cat out.txt" }, undefined, undefined, toolCtx({ cwd: spaceCwd }));
			assert.equal(r.isError, undefined, textOf(r));
			assert.ok(textOf(r).includes("space-ok"));
		} finally {
			fs.rmSync(spaceCwd, { recursive: true, force: true });
		}
	});

	await t.test("setuid probe: sandbox either refuses setuid exec or sudo runs constrained", async () => {
		const h = makeHarness();
		wireSinks(h);
		await h.runSessionStart(sessionCtx({ cwd }));
		const bash = h.tools.get("bash")!;
		const r = await bash.execute("s2", { command: "sudo -n true 2>&1; echo probe-exit=$?", timeout: 15 }, undefined, undefined, toolCtx({ cwd }));
		const text = textOf(r);
		const refused = /operation not permitted/i.test(text);
		const ranConstrained = /probe-exit=1/.test(text); // sudo ran, demanded a password, exited 1
		assert.ok(refused || ranConstrained, `unexpected setuid behavior: ${text}`);
		const observed = refused ? "sandbox refused setuid exec (EPERM)" : "sudo exec succeeded; sandbox survived (sudo exited 1 wanting a password)";
		fs.appendFileSync(new URL("../docs/spike-notes.md", import.meta.url), `\nSetuid probe (e2e): ${observed}\n`);
	});

	// cleanup
	fs.rmSync(cwd, { recursive: true, force: true });
	fs.rmSync(grantDir, { recursive: true, force: true });
	fs.rmSync(outsideFile, { force: true });
	fs.rmSync(outsideWriteFile, { force: true });
});
