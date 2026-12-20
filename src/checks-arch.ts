// Architecture checks: main executable, helper executables, framework
// binaries, native modules — and whether each can actually load under the
// architectures the main binary supports (the #1 class of "works on my
// Intel, dies on my Apple Silicon" release failure).

import { existsSync, readdirSync } from "node:fs";
import type { AuditContext } from "./checkscommon.js";
import { GROUP, fail, info, unknown, warn } from "./checkscommon.js";
import { fileArch } from "./native.js";
import { foreignBinaryType, isMachOFile } from "./macho.js";
import { helperExecutablePaths, type AppStructure } from "./bundle.js";

const A = GROUP.arch;

export interface ArchFacts {
  main: string[];
  universal: boolean;
}

// ---- native module variant grouping -----------------------------------------

const PLATFORM = "darwin|macos|osx|win32|windows|linux|android|freebsd|openbsd|sunos|aix";
const PLATFORM_WITH_MAC = `${PLATFORM}|mac`;
const ARCH = "x64\\+arm64|arm64\\+x64|x86_64|aarch64|universal|arm64|x64|ia32|x86|armv7";
const COMBO_RE = new RegExp(`(?:${PLATFORM_WITH_MAC})[._-](?:${ARCH})(?:[._-](?:msvc|gnu))?`, "gi");
const COMBO_SEGMENT_RE = new RegExp(`^(?:${PLATFORM_WITH_MAC})[._-](?:${ARCH})(?:[._-](?:msvc|gnu))?$`, "i");
const PLATFORM_SEGMENT_RE = new RegExp(`^(?:${PLATFORM})$`, "i");
const ARCH_SEGMENT_RE = new RegExp(`^(?:${ARCH})$`, "i");
const ARCH_TOKEN_RE = new RegExp(`(^|[-_.])(?:${ARCH})(?=[-_.]|$)`, "gi");

/**
 * Normalize arch/platform selector tokens out of a bundle-relative native
 * module path so sibling variants of one logical addon share a key:
 *
 *   .../prebuilds/darwin-x64/pty.node        -> .../prebuilds/<platform-arch>/pty.node
 *   .../prebuilds/darwin-arm64/pty.node      -> .../prebuilds/<platform-arch>/pty.node
 *   .../_platform_specific/mac_arm64/x.dylib -> .../_platform_specific/<platform-arch>/x.dylib
 *   .../@reflink/reflink-darwin-x64/foo.node -> .../@reflink/reflink-<platform-arch>/foo.node
 *   .../onnxruntime-node/bin/.../darwin/x64/ -> .../onnxruntime-node/bin/.../<platform>/<arch>/
 *
 * Paths without selector tokens keep their exact relative path, so unrelated
 * modules are never merged.
 */
export function nativeVariantKey(relPath: string): string {
  const segments = relPath.split("/");
  const out: string[] = [];
  for (let i = 0; i < segments.length; i += 1) {
    const segment = segments[i] ?? "";
    if (i === segments.length - 1) {
      out.push(segment.replace(COMBO_RE, "<platform-arch>").replace(ARCH_TOKEN_RE, "$1<arch>"));
      continue;
    }
    if (COMBO_SEGMENT_RE.test(segment)) {
      out.push("<platform-arch>");
      continue;
    }
    const comboNormalized = segment.replace(COMBO_RE, "<platform-arch>");
    if (PLATFORM_SEGMENT_RE.test(comboNormalized)) {
      out.push("<platform>");
      continue;
    }
    if (ARCH_SEGMENT_RE.test(comboNormalized)) {
      out.push("<arch>");
      continue;
    }
    out.push(comboNormalized.replace(ARCH_TOKEN_RE, "$1<arch>"));
  }
  return out.join("/");
}

export function runArchitecture(ctx: AuditContext): ArchFacts | undefined {
  const app = ctx.app;
  if (app === undefined) return undefined;

  if (app.execPath === undefined || !existsSync(app.execPath)) {
    ctx.collector.add(fail("arch.main", A, "Main executable missing; architecture unknown."));
    return undefined;
  }
  const main = fileArch(app.execPath, ctx.params);
  if (main.source === "none") {
    ctx.collector.add({
      id: "arch.main",
      group: A,
      status: "unknown",
      detail: "Could not determine main executable architecture (lipo AND file failed).",
      evidence: [app.execPath],
    });
    return undefined;
  }
  ctx.collector.add({
    id: "arch.main",
    group: A,
    status: main.universal ? "pass" : "info",
    detail: `Main executable: ${main.universal ? "universal (" : "single arch ("}${main.archs.join(" + ")})${main.universal ? "" : " — runs only where that arch is supported"}.`,
    evidence: [app.execPath],
  });
  if (ctx.opts.universal && !main.universal) {
    ctx.collector.add({
      id: "arch.universal-required",
      group: A,
      status: "fail",
      detail: `Release policy requires a universal binary; main executable is ${main.archs.join("")}.`,
      hint: "Build both archs into one slice (lipo or one Xcode UM build).",
    });
  }

  const supported = new Set(main.archs.map(meaningfulArch));

  // native modules: each logical macOS module must cover every architecture
  // the main executable can run. A universal app whose module ships one slice
  // still passes on one Mac and crashes on the other; "any overlap" is not
  // architecture parity.
  //
  // False-positive prevention learned from shipping Electron apps:
  //   - PE/ELF files are foreign-platform payloads (Windows/Linux prebuilds in
  //     extensions or optionalDependencies), not corrupt Mach-O modules.
  //   - Platform/arch-specific sibling files (prebuilds/darwin-x64 + darwin-arm64,
  //     _platform_specific/mac_x64 + mac_arm64, .../darwin/x64 + darwin/arm64)
  //     are alternatives selected at runtime, so their architecture coverage is
  //     united per logical module before parity is judged.
  //   - A tree with no macOS slice still emits arch.native-prebuilds.
  const problems: string[] = [];
  const foreignByTree = new Map<string, number>();
  const treeOf: Array<{ rel: string; treeRoot: string; tokens: string[] }> = [];
  const foreignPayloads: string[] = [];
  const unrecognizedPayloads: string[] = [];
  const variantGroups = new Map<string, Array<{ abs: string; rel: string }>>();
  let okModules = 0;
  let checked = 0;
  let groupedFiles = 0;
  for (const mod of app.nativeModules) {
    const prebuildSlice = prebuildDirToken(mod.abs);
    if (prebuildSlice !== undefined && !isMacSliceToken(prebuildSlice.slice)) {
      if (recognizedNonMacPlatform(prebuildSlice.slice)) {
        const treeRoot = mod.abs.slice(0, prebuildSlice.index + "/prebuilds".length);
        foreignByTree.set(treeRoot, (foreignByTree.get(treeRoot) ?? 0) + 1);
        continue; // foreign-platform slice: never a mac parity failure
      }
      // unrecognized token: still probed below (conservative)
    } else if (prebuildSlice !== undefined) {
      treeOf.push({ rel: mod.rel, treeRoot: mod.abs.slice(0, prebuildSlice.index + "/prebuilds".length), tokens: readdirNames(mod.abs.slice(0, prebuildSlice.index + "/prebuilds".length)) });
    }
    if (!isMachOFile(mod.abs)) {
      if (foreignBinaryType(mod.abs) !== undefined) foreignPayloads.push(mod.rel);
      else unrecognizedPayloads.push(mod.rel);
      continue;
    }
    const key = nativeVariantKey(mod.rel);
    const list = variantGroups.get(key) ?? [];
    list.push({ abs: mod.abs, rel: mod.rel });
    variantGroups.set(key, list);
  }

  for (const variants of variantGroups.values()) {
    checked += 1;
    if (variants.length > 1) groupedFiles += variants.length;
    const families = new Set<string>();
    const unreadable: string[] = [];
    for (const v of variants) {
      const archs = fileArch(v.abs, ctx.params);
      if (archs.source === "none") {
        unreadable.push(v.rel);
        continue;
      }
      for (const a of archs.archs) families.add(meaningfulArch(a));
    }
    for (const rel of unreadable) problems.push(`${rel}: unreadable Mach-O architecture`);
    const missing = [...supported].filter((a) => !families.has(a));
    if (missing.length > 0) {
      const label =
        variants.length === 1
          ? variants[0]?.rel ?? "(unknown)"
          : `${variants.length} grouped arch variants (${variants.slice(0, 2).map((v) => v.rel).join(", ")}${variants.length > 2 ? ", …" : ""})`;
      problems.push(`${label}: module arch ${[...families].join("·") || "none"} misses app arch ${missing.join("·")}`);
    } else if (unreadable.length === 0) {
      okModules += 1;
    }
  }
  const foreignTotal = [...foreignByTree.values()].reduce((a, b) => a + b, 0) + foreignPayloads.length;
  const emitUnrecognizedPayloads = (): void => {
    if (unrecognizedPayloads.length === 0) return;
    ctx.collector.add({
      ...unknown(
        "arch.native-payloads",
        A,
        `${unrecognizedPayloads.length} .node/.dylib file(s) are neither Mach-O nor recognized PE/ELF; they were excluded from architecture parity and remain unverified.`,
        unrecognizedPayloads.slice(0, 6),
      ),
      basis: "unknown",
    });
  };
  // prebuild trees with no mac-compatible slice at all: require() falls back
  // to source builds or dies at startup — flag, softly.
  const maclessTrees = uniqueStr(treeOf).filter((t) => !t.tokens.some(isMacSliceToken));
  const groupedGroups = [...variantGroups.values()].filter((v) => v.length > 1).length;
  if (app.nativeModules.length === 0) {
    ctx.collector.add(info("arch.native-modules", A, "No .node/.dylib payloads in the bundle (pure-JS release)."));
  } else if (problems.length > 0) {
    ctx.collector.add({
      id: "arch.native-modules",
      group: A,
      status: "fail",
      detail: `${problems.length} of ${checked} mac-relevant native modules do not cover the app's architectures.`,
      evidence: problems.slice(0, 6),
      hint: "Rebuild native modules for every arch slice the app supports; ship both slices for universal apps.",
    });
    emitUnrecognizedPayloads();
  } else if (checked === 0 && unrecognizedPayloads.length > 0) {
    ctx.collector.add({
      id: "arch.native-modules",
      group: A,
      status: "unknown",
      detail: `${unrecognizedPayloads.length} .node/.dylib file(s) are neither Mach-O nor recognized PE/ELF executables; macOS architecture coverage was not determined.`,
      evidence: unrecognizedPayloads.slice(0, 6),
      basis: "unknown",
    });
  } else if (checked === 0) {
    ctx.collector.add(
      info(
        "arch.native-modules",
        A,
        `No macOS native modules; ${foreignTotal} foreign-platform payload(s) excluded from architecture parity.`,
      ),
    );
  } else {
    const extras: string[] = [];
    if (foreignTotal > 0) extras.push(`${foreignTotal} foreign-platform payload(s) excluded`);
    if (groupedGroups > 0) extras.push(`${groupedFiles} arch-variant payload(s) grouped across ${groupedGroups} logical module(s)`);
    if (unrecognizedPayloads.length > 0) extras.push(`${unrecognizedPayloads.length} unrecognized payload(s) not classified`);
    ctx.collector.add({
      id: "arch.native-modules",
      group: A,
      status: "pass",
      detail: `${okModules}/${checked} mac-relevant native modules cover the app's architectures.` + (extras.length > 0 ? ` (${extras.join("; ")}.)` : ""),
    });
    emitUnrecognizedPayloads();
  }
  if (maclessTrees.length > 0) {
    ctx.collector.add(
      warn(
        "arch.native-prebuilds",
        A,
        `${maclessTrees.length} prebuild tree(s) ship no darwin/macos slice — requiring them on macOS falls back to source builds or fails at startup.`,
        maclessTrees.slice(0, 3).map((t) => `${relToBundle(app, t.treeRoot)} → ${t.tokens.join(", ") || "(empty)"}`),
        "Ship prebuilds for darwin or bundle the package's build outputs for the platform you target.",
      ),
    );
  }

  // helper app + framework executables parity. There are two distinct code
  // classes here; checking only frameworks leaves Electron's Helper (GPU),
  // Helper (Renderer) and Helper (Plugin) apps unexamined.
  const helperPaths = [...new Set([...helperExecutablePaths(app), ...app.frameworkBinaries])];
  const helperMismatches: string[] = [];
  for (const p of helperPaths) {
    const archs = fileArch(p, ctx.params);
    if (archs.source === "none") {
      helperMismatches.push(`${relToBundle(app, p)}: unreadable`);
      continue;
    }
    const families = new Set(archs.archs.map(meaningfulArch));
    const missing = [...supported].filter((a) => !families.has(a));
    if (missing.length > 0) {
      helperMismatches.push(`${relToBundle(app, p)}: ${archs.archs.join("·")} misses ${missing.join("·")}`);
    }
  }
  if (helperMismatches.length > 0) {
    ctx.collector.add(warn("arch.helpers", A, `${helperMismatches.length} helper/framework binaries have architectures the main app cannot run:`, helperMismatches.slice(0, 5), "Mixed-arch builds (e.g. arm64 main + x86_64 helpers) crash at helper launch."));
  } else if (helperPaths.length > 0) {
    ctx.collector.add(info("arch.helpers", A, `${helperPaths.length} helper/framework binary(ies) match the app's architectures.`));
  }

  return { main: [...supported], universal: main.universal };
}

/** Map arch tokens from codesign/lipo to loader-arch equality tokens. */
export function meaningfulArch(a: string): string {
  const norm = a.toLowerCase().replace(/\.x1$/, "");
  if (norm === "arm64e") return "arm64"; // arm64e can host arm64 code? helper side: treat as arm64 family on this check level
  if (norm === "x86_64h") return "x86_64"; // Haswell slice; same x86_64 loader family
  return norm;
}

// ---- cross-platform prebuild classification ---------------------------------

const PREBUILD_TOKEN = /\/prebuilds\/([^/]+)\//;

/**
 * Locate the node-gyp/prebuildify "prebuilds/<slice>/" directory token in an
 * absolute module path. Formatting verified live: ChatGPT.app ships
 * app.asar.unpacked/node_modules/<pkg>/prebuilds/{darwin-*,linux-*,android-*}/
 * node.napi.*.node — foreign slices bundled with mac builds.
 */
export function prebuildDirToken(abs: string): { slice: string; index: number } | undefined {
  const m = PREBUILD_TOKEN.exec(abs);
  return m ? { slice: m[1] ?? "", index: m.index } : undefined;
}

/** Tokens naming a mac-loadable slice (includes x64+arm64 combo dirs). */
export function isMacSliceToken(token: string): boolean {
  return /darwin|macos/i.test(token);
}

/** Platform tokens we recognize as intentionally-not-mac (never a fail). */
export function recognizedNonMacPlatform(token: string): boolean {
  return /^(linux|android|win32|windows|freebsd|openbsd|sunos|aix)/i.test(token);
}

function readdirNames(dir: string): string[] {
  try {
    return readdirSync(dir).slice(0, 32);
  } catch {
    return [];
  }
}

function uniqueStr(items: Array<{ rel: string; treeRoot: string; tokens: string[] }>): Array<{ rel: string; treeRoot: string; tokens: string[] }> {
  const seen = new Set<string>();
  const out: Array<{ rel: string; treeRoot: string; tokens: string[] }> = [];
  for (const t of items) {
    if (seen.has(t.treeRoot)) continue;
    seen.add(t.treeRoot);
    out.push(t);
  }
  return out;
}

function relToBundle(app: AppStructure, p: string): string {
  const bundlePath = app.bundlePath;
  if (p.startsWith(bundlePath)) return p.slice(bundlePath.length + 1);
  const parts = p.split("/");
  return parts[parts.length - 1] ?? p;
}
