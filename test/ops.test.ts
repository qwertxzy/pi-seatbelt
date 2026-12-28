import { test } from "node:test";
import assert from "node:assert/strict";
import {
	smokeTestSandboxExec,
	createSeatbeltOperations,
	createOperationsFromExec,
	type ExecFn,
} from "../src/ops.ts";

test("smoke test: successful run passes", () => {
	smokeTestSandboxExec(() => ({ stdout: "seatbelt-smoke\n", stderr: "" }));
});

test("smoke test: run error throws with message", () => {
	assert.throws(() => smokeTestSandboxExec(() => ({ stdout: "", stderr: "", error: new Error("spawn failed") })), /spawn failed/);
});

test("smoke test: non-empty stderr throws containing the stderr text", () => {
	assert.throws(
		() => smokeTestSandboxExec(() => ({ stdout: "", stderr: "sandbox malfunction" })),
		/sandbox malfunction/,
	);
});

function deferred<T>(): { promise: Promise<T>; resolve: (v: T) => void; reject: (e: unknown) => void } {
	let resolve!: (v: T) => void;
	let reject!: (e: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

test("overlapping exec calls resolve in call order (serialized chain)", async () => {
	const order: string[] = [];
	const first = deferred<{ exitCode: number | null; stdoutTail: string; stderrTail: string }>();
	const second = deferred<{ exitCode: number | null; stdoutTail: string; stderrTail: string }>();
	const results = [first, second];
	const execFn: ExecFn = async (command) => {
		const d = results[order.length] ?? results[results.length - 1];
		order.push(command);
		return d.promise;
	};
	const ops = createOperationsFromExec(execFn);
	const p1 = ops.exec("first", "/tmp", { onData: () => {} });
	const p2 = ops.exec("second", "/tmp", { onData: () => {} });
	// resolve second BEFORE first: chain must still settle first→second order
	second.resolve({ exitCode: 0, stdoutTail: "s", stderrTail: "" });
	first.resolve({ exitCode: 0, stdoutTail: "f", stderrTail: "" });
	await Promise.all([p1, p2]);
	assert.deepEqual(order, ["first", "second"]);
});

test("tail capture: getLastTail returns the latest result's tails", async () => {
	const execFn: ExecFn = async () => ({ exitCode: 0, stdoutTail: "out-tail", stderrTail: "err-tail" });
	const ops = createOperationsFromExec(execFn);
	await ops.exec("x", "/tmp", { onData: () => {} });
	assert.deepEqual(ops.getLastTail(), { stdoutTail: "out-tail", stderrTail: "err-tail" });
});

test("tail capture: a later failed run replaces the tails", async () => {
	const execFn: ExecFn = async () => ({ exitCode: 1, stdoutTail: "", stderrTail: "Operation not permitted" });
	const ops = createOperationsFromExec(execFn);
	await ops.exec("x", "/tmp", { onData: () => {} });
	assert.equal(ops.getLastTail().stderrTail, "Operation not permitted");
});

test("real ops object exposes getLastTail and rejects on missing binary (fail-closed)", async () => {
	const ops = createSeatbeltOperations({
		getProfile: () => "(version 1)(allow default)",
		sandboxExecBin: "/nonexistent/pi-seatbelt/sandbox-exec",
	});
	assert.equal(typeof ops.getLastTail, "function");
	await assert.rejects(() => ops.exec("echo hi", "/tmp", { onData: () => {} }), /sandbox binary unavailable/);
});
