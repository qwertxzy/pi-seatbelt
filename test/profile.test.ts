import { test } from "node:test";
import assert from "node:assert/strict";
import { defaults, type SeatbeltConfig } from "../src/config.ts";
import { buildProfile, sbplQuote, SYSTEM_BASELINE, type Grant } from "../src/profile.ts";

const EXPECTED_BASE = [
	`(version 1)`,
	`(deny default)`,
	`(import "system.sb")`,
	`(allow file-read-metadata)`,
	`(allow file-read-data (vnode-type DIRECTORY))`,
	`(allow file-read-data (subpath "/System") (subpath "/usr") (subpath "/bin") (subpath "/sbin") (subpath "/etc") (subpath "/private/etc") (subpath "/usr/share") (subpath "/private/var/db/dyld") (subpath "/private/var/db/timezone") (subpath "/opt/homebrew") (subpath "/nix") (subpath "/usr/local") (subpath "/System/Cryptexes") (subpath "/var/run/com.apple.security.cryptexd") (literal "/dev/null") (literal "/dev/zero") (literal "/dev/urandom") (literal "/dev/random") (subpath "/tmp/wk") (subpath "/tmp") (subpath "/private/tmp") (subpath "/var/tmp") (subpath "/private/var/tmp") (subpath "/Users/u/.pi") (subpath "/Users/u/.local"))`,
	`(allow file-write* (subpath "/tmp/wk") (subpath "/tmp") (subpath "/private/tmp") (subpath "/var/tmp") (subpath "/private/var/tmp") (subpath "/Users/u/.pi") (subpath "/Users/u/.local"))`,
	`(allow file-write* (literal "/dev/null"))`,
	`(allow process-exec* (subpath "/System") (subpath "/usr") (subpath "/bin") (subpath "/sbin") (subpath "/etc") (subpath "/private/etc") (subpath "/usr/share") (subpath "/private/var/db/dyld") (subpath "/private/var/db/timezone") (subpath "/opt/homebrew") (subpath "/nix") (subpath "/usr/local") (subpath "/System/Cryptexes") (subpath "/var/run/com.apple.security.cryptexd") (subpath "/tmp/wk") (subpath "/tmp") (subpath "/private/tmp") (subpath "/var/tmp") (subpath "/private/var/tmp") (subpath "/Users/u/.pi") (subpath "/Users/u/.local"))`,
	`(allow process-fork)`,
	`(allow network-outbound)`,
	`(allow network-inbound)`,
].join("\n");

function build(
	overrides: Partial<SeatbeltConfig>,
	grants: readonly Grant[] = [],
	opts = { netAllowed: true },
	cwd = "/tmp/wk",
	home = "/Users/u",
): string {
	return buildProfile({ ...defaults, ...overrides }, cwd, grants, opts, home);
}

test("baseline profile matches the pinned policy exactly", () => {
	assert.equal(build({}), EXPECTED_BASE);
});

test("net off swaps blanket network allows for remote tcp/udp denies", () => {
	const text = build({}, [], { netAllowed: false });
	assert.ok(!text.includes("(allow network-outbound)"));
	assert.ok(!text.includes("(allow network-inbound)"));
	assert.ok(text.includes("(deny network-outbound (remote tcp))"));
	assert.ok(text.includes("(deny network-outbound (remote udp))"));
});

test("extraReadPaths extend read-data only; extraWritePaths extend write and exec", () => {
	const text = build({ extraReadPaths: ["/foo/bar"], extraWritePaths: ["/foo/baz"] });
	const readLine = text.split("\n").find((l) => l.startsWith("(allow file-read-data (subpath"));
	assert.ok(readLine!.includes('(subpath "/foo/bar")'), `read line missing extraRead: ${readLine}`);
	const writeLine = text.split("\n").find((l) => l.startsWith("(allow file-write* (subpath"));
	assert.ok(writeLine!.includes('(subpath "/foo/baz")'), `write line missing extraWrite: ${writeLine}`);
	const execLine = text.split("\n").find((l) => l.startsWith("(allow process-exec*"));
	assert.ok(execLine!.includes('(subpath "/foo/baz")'), `exec line missing extraWrite: ${execLine}`);
	assert.ok(!writeLine!.includes('(subpath "/foo/bar")'), "extraRead leaked into write group");
});

test("prefix grants become subpath, path grants become literal, in all three groups", () => {
	const text = build({}, [
		{ kind: "prefix", path: "/a/b" },
		{ kind: "path", path: "/a/f" },
	]);
	const readLine = text.split("\n").find((l) => l.startsWith("(allow file-read-data (subpath"));
	assert.ok(readLine!.includes('(subpath "/a/b")') && readLine!.includes('(literal "/a/f")'));
	const writeLine = text.split("\n").find((l) => l.startsWith("(allow file-write* (subpath"));
	assert.ok(writeLine!.includes('(subpath "/a/b")') && writeLine!.includes('(literal "/a/f")'));
	const execLine = text.split("\n").find((l) => l.startsWith("(allow process-exec*"));
	assert.ok(execLine!.includes('(subpath "/a/b")') && execLine!.includes('(literal "/a/f")'));
});

test("grants at or under /dev are refused in the builder", () => {
	const text = build({}, [
		{ kind: "prefix", path: "/dev" },
		{ kind: "prefix", path: "/dev/disk" },
		{ kind: "prefix", path: "/okay" },
	]);
	assert.ok(!text.includes('"/dev"'));
	assert.ok(!text.includes('"/dev/disk"'));
	assert.ok(text.includes('(subpath "/okay")'));
});

test("sbplQuote escapes backslash and quote inside double quotes", () => {
	assert.equal(sbplQuote('/a "b"\\c'), '"/a \\"b\\"\\\\c"');
});

test("cwd with a space is quoted in every group and parens stay balanced", () => {
	const text = build({}, [{ kind: "prefix", path: "/my grants dir" }], { netAllowed: true }, "/my work dir");
	assert.ok(text.includes('(subpath "/my work dir")'));
	assert.ok(text.includes('(subpath "/my grants dir")'));
	assert.equal(
		(text.match(/\(/g) ?? []).length,
		(text.match(/\)/g) ?? []).length,
		"unbalanced parens in profile",
	);
});

test("SYSTEM_BASELINE is the pinned verbatim list", () => {
	assert.deepEqual([...SYSTEM_BASELINE], [
		"/System", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/usr/share",
		"/private/var/db/dyld", "/private/var/db/timezone",
		"/opt/homebrew", "/nix", "/usr/local", "/System/Cryptexes",
		"/var/run/com.apple.security.cryptexd",
	]);
});
