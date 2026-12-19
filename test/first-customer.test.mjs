// First-customer rehearsal regressions: checks that a claim of "covered" is
// not issued when the promised surface was not actually inspected.
//
// All fixtures are synthetic. Fake host tools emit data only; no artifact code
// is executed, signed, or modified.

import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync, chmodSync } from "node:fs";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const { readAppStructure, helperExecutablePaths } = require("../dist/bundle.js");
const { runPathScanChecks } = require("../dist/checks-paths.js");
const { runHashChecks } = require("../dist/checks-hashes.js");
const { runArchitecture, meaningfulArch } = require("../dist/checks-arch.js");
const { runNativeChecks } = require("../dist/checks-native.js");
const { scanPlistStrings } = require("../dist/pathscan.js");
const { Collector, defaultOptions } = require("../dist/report.js");
const { setToolOverride } = require("../dist/proc.js");

const MACHO = Buffer.from("cffaedfe00000000", "hex");

function sandbox(t) {
  const p = mkdtempSync(join(tmpdir(), "sc-first-customer-"));
  t.after(() => rmSync(p, { recursive: true, force: true }));
  return p;
}

function write(path, bytes = MACHO) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, bytes);
  chmodSync(path, 0o755);
  return path;
}

function app(t, { copyright = "", buildVersion = "140" } = {}) {
  const root = sandbox(t);
  const bundle = join(root, "Demo.app");
  mkdirSync(join(bundle, "Contents", "MacOS"), { recursive: true });
  mkdirSync(join(bundle, "Contents", "Resources"), { recursive: true });
  writeFileSync(
    join(bundle, "Contents", "Info.plist"),
    `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.test.demo</string>
  <key>CFBundleExecutable</key><string>Demo</string>
  <key>CFBundleShortVersionString</key><string>1.4.0</string>
  <key>CFBundleVersion</key><string>${buildVersion}</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  ${copyright}
</dict></plist>`,
  );
  write(join(bundle, "Contents", "MacOS", "Demo"));
  return bundle;
}

function addHelper(bundle, name, { bytes = MACHO } = {}) {
  const helper = join(bundle, "Contents", "Frameworks", `${name}.app`);
  mkdirSync(join(helper, "Contents", "MacOS"), { recursive: true });
  writeFileSync(
    join(helper, "Contents", "Info.plist"),
    `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.test.demo.${name.replace(/[^a-z0-9]/gi, "").toLowerCase()}</string>
  <key>CFBundleExecutable</key><string>${name}</string>
</dict></plist>`,
  );
  return write(join(helper, "Contents", "MacOS", name), bytes);
}

function ctx(bundle, options = {}) {
  return {
    app: readAppStructure(bundle),
    target: { kind: "bundle", input: bundle },
    opts: { ...defaultOptions, ...options },
    params: { timeoutMs: 20_000 },
    collector: new Collector(),
    toolMissing: new Set(),
    issues: [],
  };
}

test("build-host path embedded mid-sentence in Info.plist is warned, never passed", (t) => {
  const bundle = app(t, {
    copyright: "<key>NSHumanReadableCopyright</key><string>Built on /Users/demo/builds/demo — do not ship.</string>",
  });
  const scan = scanPlistStrings(readAppStructure(bundle).infoPlist.dict);
  assert.deepEqual(scan.hits, ["/Users/demo/builds/demo"]);

  const c = ctx(bundle);
  runPathScanChecks(c);
  const finding = c.collector.byId("paths.info-plist");
  assert.equal(finding.status, "warn");
  assert.match(finding.evidence.join("\n"), /\/Users\/demo\/builds\/demo/);
});

test("helper executables are part of the path-scan surface", (t) => {
  const bundle = app(t);
  const leak = Buffer.from("#!/bin/sh\n# /Users/demo/builds/demo/helper.js\n", "utf8");
  const helper = addHelper(bundle, "Demo Helper (Renderer)", { bytes: leak });
  assert.ok(helperExecutablePaths(readAppStructure(bundle)).includes(helper));

  const c = ctx(bundle);
  runPathScanChecks(c);
  const finding = c.collector.byId("paths.executables");
  assert.equal(finding.status, "warn");
  assert.match(finding.evidence.join("\n"), /Demo Helper \(Renderer\)/);
});

test("helper executables are part of the hash evidence inventory", async (t) => {
  const bundle = app(t);
  const helper = addHelper(bundle, "Demo Helper (GPU)", { bytes: Buffer.from("cffaedfe0000000000000000", "hex") });
  const c = ctx(bundle);
  await runHashChecks(c);
  const finding = c.collector.byId("hashes.executables");
  assert.equal(finding.status, "pass");
  const rel = helper.slice(bundle.length + 1);
  assert.ok(finding.evidence.some((line) => line.includes(rel)), `helper hash missing from ${finding.evidence.join(", ")}`);
});

test("a universal main plus a single-arch native module fails parity", (t) => {
  const bundle = app(t);
  write(join(bundle, "Contents", "Resources", "addon.node"));
  const script = `
    const p = process.argv.at(-1);
    if (p.endsWith("/Contents/MacOS/Demo")) {
      process.stdout.write("Architectures in the fat file: Demo are: x86_64 arm64");
    } else {
      process.stdout.write("Non-fat file: addon.node is architecture: x86_64");
    }`;
  setToolOverride("lipo", { path: process.execPath, prefix: ["-e", script, "--"] });
  t.after(() => setToolOverride("lipo", undefined));

  const c = ctx(bundle);
  runArchitecture(c);
  const finding = c.collector.byId("arch.native-modules");
  assert.equal(finding.status, "fail");
  assert.match(finding.detail, /do not cover/);
  assert.match(finding.evidence.join("\n"), /misses app arch arm64/);
  assert.equal(meaningfulArch("x86_64h"), "x86_64");
});

test("universal helper and framework binaries are checked against every app arch", (t) => {
  const bundle = app(t);
  const gpu = addHelper(bundle, "Demo Helper (GPU)");
  const script = `
    const p = process.argv.at(-1);
    if (p.endsWith("/Contents/MacOS/Demo")) {
      process.stdout.write("Architectures in the fat file: Demo are: x86_64 arm64");
    } else if (p.includes("Demo Helper (GPU)")) {
      process.stdout.write("Non-fat file: helper is architecture: arm64");
    } else {
      process.stdout.write("Non-fat file: binary is architecture: x86_64");
    }`;
  setToolOverride("lipo", { path: process.execPath, prefix: ["-e", script, "--"] });
  t.after(() => setToolOverride("lipo", undefined));

  const c = ctx(bundle);
  runArchitecture(c);
  const finding = c.collector.byId("arch.helpers");
  assert.equal(finding.status, "warn");
  assert.match(finding.evidence.join("\n"), /Demo Helper \(GPU\)/);
  assert.match(finding.evidence.join("\n"), /misses x86_64/);
  assert.ok(gpu.includes("Demo Helper (GPU)"));
});

test("otool receives a safe alias for helper names containing parentheses", (t) => {
  const bundle = app(t);
  const helper = addHelper(bundle, "Demo Helper (GPU)");
  const seen = join(sandbox(t), "seen-paths.txt");
  const script = `
    const fs = require("node:fs");
    const p = process.argv.at(-1);
    fs.appendFileSync(${JSON.stringify(seen)}, p + "\\n" + fs.realpathSync(p) + "\\n");
    process.stdout.write("Load command 0\\n      cmd LC_LOAD_DYLIB\\n         name /usr/lib/libSystem.B.dylib (offset 24)\\n");`;
  setToolOverride("otool", { path: process.execPath, prefix: ["-e", script, "--"] });
  t.after(() => setToolOverride("otool", undefined));

  const c = ctx(bundle);
  runNativeChecks(c);
  assert.equal(c.collector.byId("native.coverage"), undefined);
  const lines = readFileSync(seen, "utf8").trim().split("\n");
  const helperRead = lines.find((p) => p.includes("image-"));
  assert.ok(helperRead, `expected an aliased read; saw ${lines.join(", ")}`);
  assert.doesNotMatch(helperRead, /[()]/);
  const realIndex = lines.indexOf(helperRead) + 1;
  assert.equal(realpathSync(helper), lines[realIndex]);
  assert.equal(existsSync(helperRead), false, "alias temp tree is removed after the check");
});
