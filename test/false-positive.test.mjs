// False-positive prevention regressions derived from real shipping Electron
// apps on macOS:
//   - foreign-platform PE/ELF .node/.dylib payloads are not macOS arch failures;
//   - sibling arch variants of one logical module (prebuilds/darwin-x64 +
//     darwin-arm64, _platform_specific/mac_x64 + mac_arm64, .../darwin/x64 +
//     darwin/arm64, reflink-darwin-x64 + reflink-darwin-arm64) are alternatives;
//   - nested helper apps owned by embedded frameworks are not stale Electron
//     helpers;
//   - weak (optional) loads of Apple developer-tool paths are informational,
//     not build-host-path warning failures.
//
// All fixtures are synthetic. No installed application is modified or executed.

import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { readAppStructure } = require("../dist/bundle.js");
const { runArchitecture, nativeVariantKey } = require("../dist/checks-arch.js");
const { runNativeChecks, collectMachoTargets } = require("../dist/checks-native.js");
const { runIdentity } = require("../dist/checks-identity.js");
const { foreignBinaryType, resolveDependency } = require("../dist/macho.js");
const { Collector, defaultOptions } = require("../dist/report.js");
const { setToolOverride } = require("../dist/proc.js");

const MACHO = Buffer.from("cffaedfe00000000", "hex");

function sandbox(t) {
  const p = mkdtempSync(join(tmpdir(), "sc-fp-"));
  t.after(() => rmSync(p, { recursive: true, force: true }));
  return p;
}

function write(path, bytes = MACHO, mode = 0o644) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, bytes);
  chmodSync(path, mode);
  return path;
}

function peBytes() {
  const b = Buffer.alloc(0x80);
  b[0] = 0x4d;
  b[1] = 0x5a;
  b.writeUInt32LE(0x40, 0x3c);
  b.write("PE\0\0", 0x40, "latin1");
  return b;
}

function elfBytes() {
  return Buffer.from("7f454c46020101000000000000000000", "hex");
}

function makeApp(t, { version = "1.4.0", id = "com.test.demo", minVersion = "13.0" } = {}) {
  const root = sandbox(t);
  const bundle = join(root, "Demo.app");
  write(join(bundle, "Contents", "MacOS", "Demo"), MACHO, 0o755);
  writeFileSync(
    join(bundle, "Contents", "Info.plist"),
    `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>${id}</string>
  <key>CFBundleExecutable</key><string>Demo</string>
  <key>CFBundleShortVersionString</key><string>${version}</string>
  <key>CFBundleVersion</key><string>140</string>
  <key>LSMinimumSystemVersion</key><string>${minVersion}</string>
</dict></plist>`,
  );
  return bundle;
}

function helperApp(parentBundle, relDir, { name, id, version = "1.4.0" }) {
  const helper = join(parentBundle, relDir, `${name}.app`);
  write(join(helper, "Contents", "MacOS", name), MACHO, 0o755);
  writeFileSync(
    join(helper, "Contents", "Info.plist"),
    `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>${id}</string>
  <key>CFBundleExecutable</key><string>${name}</string>
  <key>CFBundleShortVersionString</key><string>${version}</string>
  <key>CFBundleVersion</key><string>140</string>
</dict></plist>`,
  );
  return helper;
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

function installLipo(t, script) {
  setToolOverride("lipo", { path: process.execPath, prefix: ["-e", script, "--"] });
  t.after(() => setToolOverride("lipo", undefined));
}

function installOtool(t, script) {
  setToolOverride("otool", { path: process.execPath, prefix: ["-e", script, "--"] });
  t.after(() => setToolOverride("otool", undefined));
}

function loadCommand(name, cmd = "LC_LOAD_DYLIB") {
  return `Load command 0
          cmd ${cmd}
      cmdsize 104
         name ${name} (offset 24)
   time stamp 2 Thu Jan  1 00:00:02 1970
      current version 1.0.0
compatibility version 1.0.0
`;
}

// ---- pure helpers -----------------------------------------------------------

test("foreign binary detector recognizes PE and ELF and ignores Mach-O, text, truncation and symlink", (t) => {
  const dir = sandbox(t);
  const pe = write(join(dir, "pe.node"), peBytes());
  const elf = write(join(dir, "elf.node"), elfBytes());
  const macho = write(join(dir, "macho.node"), MACHO);
  const text = write(join(dir, "text.node"), Buffer.from("not a binary"));
  const truncated = write(join(dir, "short.node"), Buffer.from("MZ"));
  const link = join(dir, "link.node");
  symlinkSync(pe, link);
  assert.equal(foreignBinaryType(pe), "pe");
  assert.equal(foreignBinaryType(elf), "elf");
  assert.equal(foreignBinaryType(macho), undefined);
  assert.equal(foreignBinaryType(text), undefined);
  assert.equal(foreignBinaryType(truncated), undefined);
  assert.equal(foreignBinaryType(link), undefined);
});

test("native variant keys normalize sibling platform/arch selectors without merging unrelated modules", () => {
  assert.equal(
    nativeVariantKey("Contents/Resources/app/node_modules/node-pty/prebuilds/darwin-x64/pty.node"),
    nativeVariantKey("Contents/Resources/app/node_modules/node-pty/prebuilds/darwin-arm64/pty.node"),
  );
  assert.equal(
    nativeVariantKey("Contents/Frameworks/Chrome.framework/Libraries/WidevineCdm/_platform_specific/mac_x64/libwidevinecdm.dylib"),
    nativeVariantKey("Contents/Frameworks/Chrome.framework/Libraries/WidevineCdm/_platform_specific/mac_arm64/libwidevinecdm.dylib"),
  );
  assert.equal(
    nativeVariantKey("Contents/Resources/runtime/node_modules/@reflink/reflink-darwin-x64/reflink.darwin-x64.node"),
    nativeVariantKey("Contents/Resources/runtime/node_modules/@reflink/reflink-darwin-arm64/reflink.darwin-arm64.node"),
  );
  assert.equal(
    nativeVariantKey("Contents/Resources/app/node_modules/onnxruntime-node/bin/napi-v3/darwin/x64/onnxruntime_binding.node"),
    nativeVariantKey("Contents/Resources/app/node_modules/onnxruntime-node/bin/napi-v3/darwin/arm64/onnxruntime_binding.node"),
  );
  assert.notEqual(
    nativeVariantKey("Contents/Resources/app/node_modules/a/build/Release/a.node"),
    nativeVariantKey("Contents/Resources/app/node_modules/b/build/Release/b.node"),
  );
});

// ---- architecture parity ----------------------------------------------------

test("foreign PE/ELF payloads are excluded from macOS parity and arch-variant siblings are grouped", (t) => {
  const bundle = makeApp(t);
  const res = join(bundle, "Contents", "Resources", "app", "node_modules");
  write(join(res, "node-pty", "prebuilds", "darwin-x64", "pty.node"));
  write(join(res, "node-pty", "prebuilds", "darwin-arm64", "pty.node"));
  write(join(res, "chromium", "_platform_specific", "mac_x64", "libwidevinecdm.dylib"));
  write(join(res, "chromium", "_platform_specific", "mac_arm64", "libwidevinecdm.dylib"));
  write(join(res, "@reflink", "reflink-darwin-x64", "reflink.darwin-x64.node"));
  write(join(res, "@reflink", "reflink-darwin-arm64", "reflink.darwin-arm64.node"));
  write(join(res, "foreign", "win32-x64-msvc", "token.node"), peBytes());
  write(join(res, "foreign", "linux-x64", "token.node"), elfBytes());

  installLipo(
    t,
    `const p = process.argv.at(-1);
     if (p.endsWith("/Contents/MacOS/Demo")) process.stdout.write("Architectures in the fat file: Demo are: x86_64 arm64");
     else if (/arm64/i.test(p)) process.stdout.write("Non-fat file: x is architecture: arm64");
     else process.stdout.write("Non-fat file: x is architecture: x86_64");`,
  );

  const c = ctx(bundle);
  runArchitecture(c);
  const finding = c.collector.byId("arch.native-modules");
  assert.equal(finding.status, "pass", JSON.stringify(finding));
  assert.match(finding.detail, /3\/3 mac-relevant native modules cover/);
  assert.match(finding.detail, /2 foreign-platform payload\(s\) excluded/);
  assert.match(finding.detail, /6 arch-variant payload\(s\) grouped across 3 logical module\(s\)/);
  assert.equal(c.collector.byId("arch.native-prebuilds"), undefined);
});

test("a grouped module missing one architecture still fails parity", (t) => {
  const bundle = makeApp(t, { minVersion: "13.0" });
  write(join(bundle, "Contents", "Resources", "app", "node_modules", "node-pty", "prebuilds", "darwin-x64", "pty.node"));
  installLipo(
    t,
    `const p = process.argv.at(-1);
     if (p.endsWith("/Contents/MacOS/Demo")) process.stdout.write("Non-fat file: Demo is architecture: arm64");
     else process.stdout.write("Non-fat file: x is architecture: x86_64");`,
  );
  const c = ctx(bundle);
  runArchitecture(c);
  const finding = c.collector.byId("arch.native-modules");
  assert.equal(finding.status, "fail");
  assert.match(finding.evidence.join("\n"), /misses app arch arm64/);
});

test("foreign-only prebuild slices are counted as excluded without claiming macOS modules", (t) => {
  const bundle = makeApp(t);
  write(join(bundle, "Contents", "Resources", "app", "node_modules", "demo", "prebuilds", "linux-x64", "demo.node"), elfBytes());
  installLipo(t, `process.stdout.write("Non-fat file: Demo is architecture: arm64");`);
  const c = ctx(bundle);
  runArchitecture(c);
  const finding = c.collector.byId("arch.native-modules");
  assert.equal(finding.status, "info");
  assert.match(finding.detail, /No macOS native modules; 1 foreign-platform payload\(s\) excluded/);
  assert.equal(c.collector.findings.some((f) => f.status === "fail"), false);
});

test("unrecognized native payloads remain recorded when another module fails parity", (t) => {
  const bundle = makeApp(t);
  write(join(bundle, "Contents", "Resources", "app", "node_modules", "node-pty", "prebuilds", "darwin-x64", "pty.node"));
  write(join(bundle, "Contents", "Resources", "mystery.node"), Buffer.from("not Mach-O and not PE or ELF"));
  installLipo(
    t,
    `const p = process.argv.at(-1);
     if (p.endsWith("/Contents/MacOS/Demo")) process.stdout.write("Architectures in the fat file: Demo are: x86_64 arm64");
     else process.stdout.write("Non-fat file: x is architecture: x86_64");`,
  );
  const c = ctx(bundle);
  runArchitecture(c);
  assert.equal(c.collector.byId("arch.native-modules").status, "fail");
  const unknownFinding = c.collector.byId("arch.native-payloads");
  assert.equal(unknownFinding.status, "unknown");
  assert.match(unknownFinding.evidence.join("\n"), /mystery\.node/);
});

test("unrecognized native bytes are unknown coverage, never an architecture failure", (t) => {
  const bundle = makeApp(t);
  write(join(bundle, "Contents", "Resources", "mystery.node"), Buffer.from("not Mach-O and not PE or ELF"));
  installLipo(
    t,
    `const p = process.argv.at(-1);
     if (p.endsWith("/Contents/MacOS/Demo")) process.stdout.write("Architectures in the fat file: Demo are: x86_64 arm64");`,
  );
  const c = ctx(bundle);
  runArchitecture(c);
  const finding = c.collector.byId("arch.native-modules");
  assert.equal(finding.status, "unknown");
  assert.match(finding.detail, /neither Mach-O nor recognized PE\/ELF/);
  assert.equal(c.collector.findings.some((f) => f.status === "fail"), false);
});

// ---- native inventory -------------------------------------------------------

test("native checks report recognized foreign payloads as info without unknown coverage", (t) => {
  const bundle = makeApp(t);
  write(join(bundle, "Contents", "Resources", "win.node"), peBytes());
  write(join(bundle, "Contents", "Resources", "linux.node"), elfBytes());
  installOtool(t, `process.stdout.write(${JSON.stringify(loadCommand("/usr/lib/libSystem.B.dylib"))});`);

  const inv = collectMachoTargets(readAppStructure(bundle));
  assert.equal(inv.foreignNative, 2);
  assert.equal(inv.unrecognizedNative, 0);

  const c = ctx(bundle);
  runNativeChecks(c);
  assert.equal(c.collector.byId("native.foreign-platform").status, "info");
  assert.equal(c.collector.byId("native.foreign-platform").basis, "verified");
  assert.equal(c.collector.byId("native.foreign-payloads"), undefined);
  assert.equal(c.collector.byId("native.coverage"), undefined);
});

test("unrecognized native bytes remain unknown coverage, not a clean pass", (t) => {
  const bundle = makeApp(t);
  write(join(bundle, "Contents", "Resources", "bad.node"), Buffer.from("not Mach-O"));
  installOtool(t, `process.stdout.write(${JSON.stringify(loadCommand("/usr/lib/libSystem.B.dylib"))});`);
  const c = ctx(bundle);
  runNativeChecks(c);
  assert.equal(c.collector.byId("native.foreign-payloads").status, "unknown");
  assert.equal(c.collector.byId("native.foreign-platform"), undefined);
});

// ---- helper metadata --------------------------------------------------------

test("nested independent helper apps do not trigger stale-helper warnings; top-level mismatches still do", (t) => {
  const bundle = makeApp(t);
  helperApp(bundle, join("Contents", "Frameworks"), { name: "Demo Helper", id: "com.test.demo.helper" });
  helperApp(bundle, join("Contents", "Frameworks", "Sparkle.framework", "Versions", "B"), {
    name: "Updater",
    id: "org.sparkle-project.Sparkle.Updater",
    version: "2.9.3",
  });

  const c = ctx(bundle);
  runIdentity(c);
  const info = c.collector.byId("bundle.helper-metadata");
  assert.equal(info.status, "info");
  assert.match(info.detail, /1 helper app\(s\)/);
  assert.equal(info.evidence, undefined);

  helperApp(bundle, join("Contents", "Frameworks"), { name: "Demo Helper", id: "com.test.demo.helper", version: "1.3.0" });
  const c2 = ctx(bundle);
  runIdentity(c2);
  const warn = c2.collector.byId("bundle.helper-metadata");
  assert.equal(warn.status, "warn");
  assert.match(warn.evidence.join("\n"), /Demo Helper\.app: CFBundleShortVersionString=1\.3\.0/);
});

// ---- weak external dependencies ---------------------------------------------

test("weak optional developer-tool loads are info, not build-host-path warnings; required loads still warn", (t) => {
  const input = { modulePath: "/App/Demo", moduleRpaths: [], executables: [] };
  assert.equal(resolveDependency("/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/CoreSimulator", input).kind, "absolute-other");

  const bundle = makeApp(t);
  const weak = loadCommand(
    "/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/CoreSimulator",
    "LC_LOAD_WEAK_DYLIB",
  );
  installOtool(t, `process.stdout.write(${JSON.stringify(weak)});`);

  const c = ctx(bundle);
  runNativeChecks(c);
  assert.equal(c.collector.byId("native.host-paths"), undefined);
  assert.equal(c.collector.byId("native.absolute-targets"), undefined);
  const optional = c.collector.byId("native.optional-external");
  assert.equal(optional.status, "info");
  assert.equal(optional.basis, "inferred");
  assert.match(optional.evidence.join("\n"), /CoreSimulator\.framework/);

  const required = loadCommand("/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/CoreSimulator");
  installOtool(t, `process.stdout.write(${JSON.stringify(required)});`);
  const c2 = ctx(bundle);
  runNativeChecks(c2);
  assert.equal(c2.collector.byId("native.host-paths"), undefined);
  const abs = c2.collector.byId("native.absolute-targets");
  assert.equal(abs.status, "warn");
  assert.match(abs.evidence.join("\n"), /CoreSimulator\.framework/);
});
