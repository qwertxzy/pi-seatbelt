import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const pkgRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

test("pi manifest declares extensions as an array of existing files", () => {
	// readPiManifest accepts ONLY pi.extensions as an array of strings — a
	// bare string is silently dropped and the package contributes zero
	// resources (discovered this the hard way: no warning, no tools).
	const pkg = JSON.parse(fs.readFileSync(path.join(pkgRoot, "package.json"), "utf8"));
	assert.ok(pkg.pi, "package.json must have a pi field");
	assert.ok(Array.isArray(pkg.pi.extensions), "pi.extensions must be an array, not a string");
	assert.ok(pkg.pi.extensions.length > 0, "pi.extensions must not be empty");
	for (const entry of pkg.pi.extensions) {
		assert.equal(typeof entry, "string");
		assert.ok(fs.existsSync(path.join(pkgRoot, entry)), `declared extension missing: ${entry}`);
	}
});
