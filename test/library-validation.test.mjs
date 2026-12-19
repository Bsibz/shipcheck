// Hardened-runtime / library-validation regression coverage.
//
// Fixtures are sanitized copies of the ConsoleLab iGreenLight broken/repaired
// signing fields plus synthetic Developer ID, Apple platform and ordinary
// ad-hoc development cases. Fake host tools emit fixture data only; no
// inspected application is launched or executed.

import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const FIX = join(ROOT, "test", "fixtures", "library-validation");
const require = createRequire(import.meta.url);

const { parseDisplay, parseEntitlementsOutput } = require("../dist/codesign.js");
const { readAppStructure } = require("../dist/bundle.js");
const { runNativeChecks } = require("../dist/checks-native.js");
const { Collector, defaultOptions } = require("../dist/report.js");
const { setToolOverride } = require("../dist/proc.js");
const {
  DISABLE_LIBRARY_VALIDATION,
  classifyLibraryValidation,
  hasDisableLibraryValidation,
  isApplePlatformDependency,
  isApplePlatformPath,
  normalizeTeamId,
} = require("../dist/checks-library-validation.js");

const MACHO = Buffer.from("cffaedfe00000000", "hex");

function fixture(name) {
  return readFileSync(join(FIX, name), "utf8");
}

function sandbox(t) {
  const p = mkdtempSync(join(tmpdir(), "sc-lv-"));
  t.after(() => rmSync(p, { recursive: true, force: true }));
  return p;
}

function writeExecutable(path, bytes = MACHO) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, bytes);
  chmodSync(path, 0o755);
  return path;
}

function makeBundle(t, { mainName = "iGreenLight", framework = "WebRTC" } = {}) {
  const root = sandbox(t);
  const bundle = join(root, "Demo.app");
  const main = writeExecutable(join(bundle, "Contents", "MacOS", mainName));
  const frameworkDir = join(bundle, "Contents", "Frameworks", `${framework}.framework`);
  const frameworkBinary = writeExecutable(join(frameworkDir, "Versions", "A", framework));
  symlinkSync("A", join(frameworkDir, "Versions", "Current"));
  symlinkSync(`Versions/Current/${framework}`, join(frameworkDir, framework));
  writeFileSync(
    join(bundle, "Contents", "Info.plist"),
    `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.demo</string>
  <key>CFBundleExecutable</key><string>${mainName}</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
</dict></plist>`,
  );
  return { root, bundle, main, frameworkBinary };
}

const CODESIGN_HANDLER = `
const fs = require("node:fs");
const cfg = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const args = process.argv.slice(3);
const target = args[args.length - 1] || "";
const rule = cfg.rules.find((r) => target.includes(r.match));
if (args.includes("--entitlements")) {
  if (rule) {
    if (rule.entitlementsText !== undefined) process.stdout.write(rule.entitlementsText);
    else if (rule.entitlements !== undefined) process.stdout.write(fs.readFileSync(rule.entitlements, "utf8"));
  }
  process.exit(0);
}
if (args.includes("--verbose=4")) {
  if (!rule) {
    process.stderr.write(target + ": code object is not signed at all\\n");
    process.exit(1);
  }
  const text = rule.displayText !== undefined ? rule.displayText : fs.readFileSync(rule.display, "utf8");
  process.stderr.write(text);
  process.exit(0);
}
process.exit(0);
`;

const OTOOL_HANDLER = `
const fs = require("node:fs");
const cfg = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const args = process.argv.slice(3);
const target = args[args.length - 1] || "";
const rule = cfg.rules.find((r) => target.includes(r.match));
if (!rule) process.exit(0);
const text = rule.outputText !== undefined ? rule.outputText : fs.readFileSync(rule.output, "utf8");
process.stdout.write(text);
process.exit(0);
`;

function installFakeTool(t, tool, handler, config) {
  const dir = sandbox(t);
  const cfgPath = join(dir, `${tool}-config.json`);
  const scriptPath = join(dir, `${tool}-handler.cjs`);
  writeFileSync(cfgPath, JSON.stringify(config));
  writeFileSync(scriptPath, handler);
  setToolOverride(tool, { path: process.execPath, prefix: [scriptPath, cfgPath] });
  t.after(() => setToolOverride(tool, undefined));
}

function systemOnlyOtool() {
  return `Load command 0
          cmd LC_LOAD_DYLIB
      cmdsize 104
         name /System/Library/Frameworks/Foundation.framework/Versions/C/Foundation (offset 24)
   time stamp 2 Thu Jan  1 00:00:02 1970
      current version 5027.2.9
compatibility version 300.0.0
`;
}

function loadCommandOtool(name, cmd = "LC_LOAD_DYLIB") {
  return `Load command 0
          cmd ${cmd}
      cmdsize 56
         name ${name} (offset 24)
   time stamp 2 Thu Jan  1 00:00:02 1970
      current version 0.0.0
compatibility version 0.0.0
Load command 1
          cmd LC_RPATH
      cmdsize 48
         path @executable_path/../Frameworks (offset 12)
`;
}

function ctx(bundle) {
  return {
    app: readAppStructure(bundle),
    target: { kind: "bundle", input: bundle },
    opts: { ...defaultOptions },
    params: { timeoutMs: 20_000 },
    collector: new Collector(),
    toolMissing: new Set(),
    issues: [],
  };
}

function runWithFixture(t, { mainDisplay, mainEntitlements, dependencyDisplay, mainOtool, dependencyOtool, framework = "WebRTC" }) {
  const app = makeBundle(t, { framework });
  installFakeTool(t, "otool", OTOOL_HANDLER, {
    rules: [
      { match: `/Contents/MacOS/${app.main.split("/").pop()}`, outputText: mainOtool },
      { match: `/${framework}.framework/`, outputText: dependencyOtool ?? systemOnlyOtool() },
    ],
  });
  const rules = [
    { match: `/Contents/MacOS/${app.main.split("/").pop()}`, display: mainDisplay, entitlements: mainEntitlements },
    { match: `/${framework}.framework/`, display: dependencyDisplay },
  ];
  installFakeTool(t, "codesign", CODESIGN_HANDLER, { rules });
  const c = ctx(app.bundle);
  runNativeChecks(c);
  return { c, app };
}

// ---- parsers and pure classifier ---------------------------------------------

test("codesign parser records hardened runtime, library-validation flag and Apple platform identifier", () => {
  const broken = parseDisplay(fixture("consolelab-broken-main.codesign.txt"), "", 0);
  assert.equal(broken.hardenedRuntime, true);
  assert.equal(broken.libraryValidationRequired, true);
  assert.equal(broken.signatureAdhoc, true);
  assert.equal(normalizeTeamId(broken.teamIdentifier), undefined);

  const webrtc = parseDisplay(fixture("consolelab-broken-webrtc.codesign.txt"), "", 0);
  assert.equal(webrtc.hardenedRuntime, true);
  assert.equal(webrtc.libraryValidationRequired, true);
  assert.equal(normalizeTeamId(webrtc.teamIdentifier), undefined);

  const applePlatform = parseDisplay(fixture("apple-platform-dependency.codesign.txt"), "", 0);
  assert.equal(applePlatform.platformIdentifier, "27");
  assert.equal(applePlatform.hardenedRuntime, false);
  assert.equal(applePlatform.libraryValidationRequired, false);
  assert.equal(isApplePlatformDependency(applePlatform), true);

  const libraryFlag = parseDisplay(fixture("apple-library-validation.codesign.txt"), "", 0);
  assert.equal(libraryFlag.hardenedRuntime, false);
  assert.equal(libraryFlag.libraryValidationRequired, true, "explicit library-validation flag is recognized without runtime");

  const adhocDev = parseDisplay(fixture("adhoc-development-main.codesign.txt"), "", 0);
  assert.equal(adhocDev.hardenedRuntime, false);
  assert.equal(adhocDev.libraryValidationRequired, false);
});

test("entitlement exception requires disable-library-validation=true; get-task-allow is not a substitute", () => {
  const broken = parseEntitlementsOutput(fixture("consolelab-broken-main.entitlements.xml"));
  const repaired = parseEntitlementsOutput(fixture("consolelab-repaired-main.entitlements.xml"));
  assert.equal(hasDisableLibraryValidation(broken), false);
  assert.equal(broken.dict["com.apple.security.get-task-allow"], true);
  assert.equal(hasDisableLibraryValidation(repaired), true);
  assert.equal(repaired.dict[DISABLE_LIBRARY_VALIDATION], true);
  assert.equal(hasDisableLibraryValidation(parseEntitlementsOutput(`<?xml version="1.0"?><plist version="1.0"><dict><key>${DISABLE_LIBRARY_VALIDATION}</key><false/></dict></plist>`)), false);
});

test("pure classifier detects the ad-hoc/no-Team hardened-runtime combination", () => {
  const brokenMain = parseDisplay(fixture("consolelab-broken-main.codesign.txt"), "", 0);
  const webrtc = parseDisplay(fixture("consolelab-broken-webrtc.codesign.txt"), "", 0);
  const brokenEnt = parseEntitlementsOutput(fixture("consolelab-broken-main.entitlements.xml"));
  const repairedEnt = parseEntitlementsOutput(fixture("consolelab-repaired-main.entitlements.xml"));

  const broken = classifyLibraryValidation(brokenMain, brokenEnt, webrtc);
  assert.equal(broken.kind, "incompatible");
  assert.match(broken.reason, /ad-hoc \(no Team ID\)/);

  const repaired = classifyLibraryValidation(brokenMain, repairedEnt, webrtc);
  assert.equal(repaired.kind, "exception");
  assert.equal(hasDisableLibraryValidation(repairedEnt), true);
});

test("pure classifier accepts same-Team Developer ID builds and Apple platform code, rejects mismatches", () => {
  const devMain = parseDisplay(fixture("developer-id-main.codesign.txt"), "", 0);
  const sameTeam = parseDisplay(fixture("developer-id-same-team-dependency.codesign.txt"), "", 0);
  const otherTeam = parseDisplay(fixture("developer-id-other-team-dependency.codesign.txt"), "", 0);
  const apple = parseDisplay(fixture("apple-platform-dependency.codesign.txt"), "", 0);
  const adhocDep = parseDisplay(fixture("consolelab-broken-webrtc.codesign.txt"), "", 0);
  const adhocDev = parseDisplay(fixture("adhoc-development-main.codesign.txt"), "", 0);
  const emptyEnt = { present: false };

  assert.deepEqual(classifyLibraryValidation(devMain, emptyEnt, sameTeam), { kind: "same-team", team: "ABCDE12345" });
  const mismatch = classifyLibraryValidation(devMain, emptyEnt, otherTeam);
  assert.equal(mismatch.kind, "incompatible");
  assert.match(mismatch.reason, /ABCDE12345 != dependency Team ID ZZZZZ99999/);
  const adhocAgainstDev = classifyLibraryValidation(devMain, emptyEnt, adhocDep);
  assert.equal(adhocAgainstDev.kind, "incompatible");
  assert.match(adhocAgainstDev.reason, /dependency is ad-hoc/);
  assert.equal(classifyLibraryValidation(devMain, emptyEnt, sameTeam, "/usr/lib/libSystem.B.dylib").kind, "platform");
  assert.equal(classifyLibraryValidation(devMain, emptyEnt, apple).kind, "platform");
  assert.equal(classifyLibraryValidation(adhocDev, emptyEnt, adhocDep).kind, "not-required");

  assert.equal(isApplePlatformPath("/System/Library/Frameworks/Foundation.framework/Foundation"), true);
  assert.equal(isApplePlatformPath("/usr/lib/libSystem.B.dylib"), true);
  assert.equal(isApplePlatformPath("/Library/Apple/usr/libexec/oah/libRosettaRuntime"), true);
  assert.equal(isApplePlatformPath("/opt/example/libCustom.dylib"), false);
});

// ---- end-to-end check through runNativeChecks with fake host tools ----------

test("broken ConsoleLab fixture fails as a statically inferred library-validation launch blocker", (t) => {
  const { c, app } = runWithFixture(t, {
    mainDisplay: join(FIX, "consolelab-broken-main.codesign.txt"),
    mainEntitlements: join(FIX, "consolelab-broken-main.entitlements.xml"),
    dependencyDisplay: join(FIX, "consolelab-broken-webrtc.codesign.txt"),
    mainOtool: fixture("consolelab-main.otool-l.txt"),
    dependencyOtool: fixture("consolelab-webrtc.otool-l.txt"),
  });
  const finding = c.collector.byId("sign.library-validation");
  assert.ok(finding, "sign.library-validation finding missing");
  assert.equal(finding.status, "fail");
  assert.equal(finding.basis, "inferred", "static diagnosis is not a confirmed runtime failure");
  assert.match(finding.detail, /target not launched/);
  assert.match(finding.detail, /not a confirmed runtime failure/);
  assert.match(finding.detail, /library-validation/);
  assert.match(finding.detail, /Team ID/);
  const evidence = finding.evidence.join("\n");
  assert.match(evidence, /Contents\/MacOS\/iGreenLight/);
  assert.match(evidence, /flags=\(adhoc,runtime\)/);
  assert.match(evidence, /WebRTC\.framework\/Versions\/A\/WebRTC/);
  assert.match(evidence, /disable-library-validation=absent/);
  assert.equal(c.collector.worst(), "failures");
  assert.ok(app.bundle.includes("Demo.app"));
});

test("repaired ConsoleLab fixture with disable-library-validation does not fail", (t) => {
  const { c } = runWithFixture(t, {
    mainDisplay: join(FIX, "consolelab-repaired-main.codesign.txt"),
    mainEntitlements: join(FIX, "consolelab-repaired-main.entitlements.xml"),
    dependencyDisplay: join(FIX, "consolelab-broken-webrtc.codesign.txt"),
    mainOtool: fixture("consolelab-main.otool-l.txt"),
    dependencyOtool: fixture("consolelab-webrtc.otool-l.txt"),
  });
  const finding = c.collector.byId("sign.library-validation");
  assert.equal(finding.status, "pass");
  assert.equal(finding.basis, "inferred");
  assert.match(finding.detail, /disable-library-validation/);
  assert.equal(c.collector.worst(), "clean");
});

test("valid Developer ID same-Team build passes; cross-Team embedded dependency fails", (t) => {
  const same = runWithFixture(t, {
    mainDisplay: join(FIX, "developer-id-main.codesign.txt"),
    dependencyDisplay: join(FIX, "developer-id-same-team-dependency.codesign.txt"),
    mainOtool: loadCommandOtool("@rpath/Example.framework/Example"),
    framework: "Example",
  });
  const passFinding = same.c.collector.byId("sign.library-validation");
  assert.equal(passFinding.status, "pass");
  assert.match(passFinding.detail, /same-Team load/);
  assert.equal(same.c.collector.worst(), "clean");

  const different = runWithFixture(t, {
    mainDisplay: join(FIX, "developer-id-main.codesign.txt"),
    dependencyDisplay: join(FIX, "developer-id-other-team-dependency.codesign.txt"),
    mainOtool: loadCommandOtool("@rpath/Example.framework/Example"),
    framework: "Example",
  });
  const failFinding = different.c.collector.byId("sign.library-validation");
  assert.equal(failFinding.status, "fail");
  assert.equal(failFinding.basis, "inferred");
  assert.match(failFinding.evidence.join("\n"), /ABCDE12345 != dependency Team ID ZZZZZ99999/);
});

test("embedded Apple platform dependency is accepted for an ad-hoc hardened-runtime main", (t) => {
  const { c } = runWithFixture(t, {
    mainDisplay: join(FIX, "consolelab-broken-main.codesign.txt"),
    mainEntitlements: join(FIX, "consolelab-broken-main.entitlements.xml"),
    dependencyDisplay: join(FIX, "apple-platform-dependency.codesign.txt"),
    mainOtool: loadCommandOtool("@rpath/ApplePlatform.framework/ApplePlatform"),
    framework: "ApplePlatform",
  });
  const finding = c.collector.byId("sign.library-validation");
  assert.equal(finding.status, "pass");
  assert.match(finding.detail, /platform load/);
  assert.equal(c.collector.worst(), "clean");
});

test("system-library-only hardened-runtime app has no embedded-dependency failure", (t) => {
  const app = makeBundle(t);
  installFakeTool(t, "otool", OTOOL_HANDLER, {
    rules: [
      { match: "/Contents/MacOS/iGreenLight", outputText: systemOnlyOtool() },
      { match: "/WebRTC.framework/", outputText: fixture("consolelab-webrtc.otool-l.txt") },
    ],
  });
  installFakeTool(t, "codesign", CODESIGN_HANDLER, {
    rules: [
      { match: "/Contents/MacOS/iGreenLight", display: join(FIX, "consolelab-broken-main.codesign.txt"), entitlements: join(FIX, "consolelab-broken-main.entitlements.xml") },
      { match: "/WebRTC.framework/", display: join(FIX, "consolelab-broken-webrtc.codesign.txt") },
    ],
  });
  const c = ctx(app.bundle);
  runNativeChecks(c);
  const finding = c.collector.byId("sign.library-validation");
  assert.equal(finding.status, "pass");
  assert.doesNotMatch(finding.detail, /blocker/);
});

test("ordinary ad-hoc development configuration without hardened runtime is not blocked", (t) => {
  const { c } = runWithFixture(t, {
    mainDisplay: join(FIX, "adhoc-development-main.codesign.txt"),
    mainEntitlements: join(FIX, "consolelab-broken-main.entitlements.xml"),
    dependencyDisplay: join(FIX, "consolelab-broken-webrtc.codesign.txt"),
    mainOtool: fixture("consolelab-main.otool-l.txt"),
    dependencyOtool: fixture("consolelab-webrtc.otool-l.txt"),
  });
  const finding = c.collector.byId("sign.library-validation");
  assert.equal(finding.status, "info");
  assert.equal(finding.basis, "inferred");
  assert.match(finding.detail, /not applicable/);
  assert.equal(c.collector.worst(), "clean");
});

test("weak dependency mismatch is reported as an inferred risk, not a deterministic fail", (t) => {
  const { c } = runWithFixture(t, {
    mainDisplay: join(FIX, "consolelab-broken-main.codesign.txt"),
    mainEntitlements: join(FIX, "consolelab-broken-main.entitlements.xml"),
    dependencyDisplay: join(FIX, "consolelab-broken-webrtc.codesign.txt"),
    mainOtool: loadCommandOtool("@rpath/WebRTC.framework/WebRTC", "LC_LOAD_WEAK_DYLIB"),
    dependencyOtool: fixture("consolelab-webrtc.otool-l.txt"),
  });
  const finding = c.collector.byId("sign.library-validation");
  assert.equal(finding.status, "warn");
  assert.equal(finding.basis, "inferred");
  assert.match(finding.detail, /optional \(weak\)/);
  assert.match(finding.detail, /confirm with a separate launch test/);
  assert.notEqual(c.collector.worst(), "failures");
});

test("unreadable codesign input remains unknown, never a fail or a pass", (t) => {
  const app = makeBundle(t);
  installFakeTool(t, "otool", OTOOL_HANDLER, {
    rules: [
      { match: "/Contents/MacOS/iGreenLight", outputText: fixture("consolelab-main.otool-l.txt") },
      { match: "/WebRTC.framework/", outputText: fixture("consolelab-webrtc.otool-l.txt") },
    ],
  });
  setToolOverride("codesign", { path: join(sandbox(t), "does-not-exist") });
  t.after(() => setToolOverride("codesign", undefined));
  const c = ctx(app.bundle);
  runNativeChecks(c);
  const finding = c.collector.byId("sign.library-validation");
  assert.equal(finding.status, "unknown");
  assert.equal(finding.basis, "unknown");
});

test("unanalysed hardened-runtime executable yields unknown coverage instead of a pass", (t) => {
  const app = makeBundle(t);
  installFakeTool(t, "otool", OTOOL_HANDLER, { rules: [] });
  installFakeTool(t, "codesign", CODESIGN_HANDLER, {
    rules: [
      { match: "/Contents/MacOS/iGreenLight", display: join(FIX, "consolelab-broken-main.codesign.txt"), entitlements: join(FIX, "consolelab-broken-main.entitlements.xml") },
      { match: "/WebRTC.framework/", display: join(FIX, "consolelab-broken-webrtc.codesign.txt") },
    ],
  });
  const c = ctx(app.bundle);
  runNativeChecks(c);
  const finding = c.collector.byId("sign.library-validation");
  assert.equal(finding.status, "unknown");
  assert.equal(finding.basis, "unknown");
  assert.match(finding.evidence.join("\n"), /load commands were not analyzed/);
});
