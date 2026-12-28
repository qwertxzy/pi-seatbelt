import { test } from "node:test";
import assert from "node:assert/strict";
import { looksLikeSandboxDenial, buildHint, extractPaths } from "../src/hint.ts";

test("denial: exit 1 with Permission denied names the case", () => {
	assert.equal(looksLikeSandboxDenial(1, "", "head: cannot open '/secret': Permission denied"), true);
});

test("denial: macOS EPERM wording (Operation not permitted) with exit 1", () => {
	assert.equal(looksLikeSandboxDenial(1, "", "cat: /Users/u/.zshrc: Operation not permitted"), true);
});

test("denial: exit 126 with operation not permitted", () => {
	assert.equal(looksLikeSandboxDenial(126, "", "sh: /x: Operation not permitted"), true);
});

test("clean success is not a denial", () => {
	assert.equal(looksLikeSandboxDenial(0, "all ok", ""), false);
});

test("unrelated error with exit 2 is not a denial", () => {
	assert.equal(looksLikeSandboxDenial(2, "", "fatal: something else totally"), false);
});

test("hint extracts the path from typical denial output and mentions grant", () => {
	const hint = buildHint("cat: /Users/u/.zshrc: Operation not permitted");
	assert.ok(hint.includes("/Users/u/.zshrc"));
	assert.ok(hint.includes("grant"));
	assert.ok(hint.includes("seatbelt"));
	assert.ok(!hint.includes("landrun"));
});

test("hint suggests at most 3 paths", () => {
	const out = [
		"a: cannot open '/a': Permission denied",
		"b: cannot open '/b': Permission denied",
		"c: cannot open '/c': Permission denied",
		"d: cannot open '/d': Permission denied",
	].join("\n");
	const hint = buildHint(out);
	const count = hint.split("suggested path").length - 1;
	assert.equal(count, 3);
});

test("hint with no candidates points the agent at the output", () => {
	const hint = buildHint("random failure output without paths");
	assert.ok(hint.includes("identify the denied path"));
	assert.ok(hint.includes("grant"));
});

test("hint prefers quoted absolute paths, ignores relative ones", () => {
	const hint = buildHint("error: cannot read 'relative/x' and '/abs/y'");
	assert.ok(hint.includes("/abs/y"));
});

test("extractPaths: most recent first, deduped", () => {
	const out = [
		"first '/old/path' denied",
		"second '/old/path' denied",
		"third '/new/path' denied",
	].join("\n");
	assert.deepEqual(extractPaths(out), ["/new/path", "/old/path"]);
});
