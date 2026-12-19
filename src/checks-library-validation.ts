// Hardened-runtime library-validation compatibility checks.
//
// dyld requires library validation for a process whose CodeDirectory carries
// the hardened-runtime or library-validation flag. Unless the process has
// com.apple.security.cs.disable-library-validation, every non-platform image it
// loads must be signed by the same Team ID. An ad-hoc process has no Team ID,
// so loading an embedded ad-hoc framework (the ConsoleLab WebRTC failure) is
// rejected before main() runs.
//
// This check is static: it correlates codesign facts, entitlements and parsed
// load commands. It never launches the inspected application. A deterministic
// Team ID mismatch on a required non-platform load is reported as a blocking
// static inference (basis: inferred), not as a confirmed runtime failure;
// runtime confirmation requires a separate launch/crash receipt.

import { existsSync, realpathSync } from "node:fs";
import { posix, resolve } from "node:path";
import type { AuditContext } from "./checkscommon.js";
import { GROUP, fail, info, pass, unknown, warn } from "./checkscommon.js";
import {
  displayEntitlements,
  displayInfo,
  type CodeInfo,
  type EntitlementsInfo,
} from "./codesign.js";
import { isMachOFile } from "./macho.js";

const S = GROUP.signing;

export const DISABLE_LIBRARY_VALIDATION = "com.apple.security.cs.disable-library-validation";

export interface LibraryValidationTarget {
  abs: string;
  rel: string;
  role: string;
}

export interface LibraryValidationLoad {
  fromAbs: string;
  fromRel: string;
  arch: string;
  cmd: string;
  name: string;
  resolvedAbs: string;
  resolvedRel: string;
}

export interface LibraryValidationAnalysis {
  /** All analyzed Mach-O images, including dependencies reached through load commands. */
  targets: LibraryValidationTarget[];
  /** Main and helper executables that can act as a dyld process root. */
  executableTargets: LibraryValidationTarget[];
  /** Bundled load-command edges with a confined resolved file. */
  loads: LibraryValidationLoad[];
}

export type LibraryValidationCompatibility =
  | { kind: "not-required" }
  | { kind: "exception" }
  | { kind: "platform" }
  | { kind: "same-team"; team: string }
  | { kind: "incompatible"; reason: string; processTeam?: string; dependencyTeam?: string }
  | { kind: "unknown"; reason: string };

export function normalizeTeamId(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  if (trimmed === "" || /^(not set|none|unavailable|unknown)$/i.test(trimmed)) return undefined;
  return trimmed;
}

export function hasDisableLibraryValidation(ent: EntitlementsInfo): boolean {
  return ent.present === true && ent.dict?.[DISABLE_LIBRARY_VALIDATION] === true;
}

/** Apple platform locations dyld treats as platform code without a Team ID match. */
export function isApplePlatformPath(path: string): boolean {
  if (!path.startsWith("/")) return false;
  const normalized = posix.normalize(path);
  return (
    normalized.startsWith("/System/") ||
    normalized.startsWith("/usr/lib/") ||
    normalized.startsWith("/Library/Apple/")
  );
}

/**
 * Apple platform code is accepted by library validation. Besides system paths,
 * Apple-signed platform binaries carry Platform identifier (or the macOS
 * Software Signing leaf anchored at Apple Root CA) and no Team ID. Avoid
 * treating an arbitrary certificate name as platform authority.
 */
export function isApplePlatformAuthority(authority: readonly string[], platformIdentifier?: string): boolean {
  if (platformIdentifier !== undefined && platformIdentifier.trim() !== "" && platformIdentifier.trim() !== "0") {
    return true;
  }
  const leaf = authority[0]?.trim() ?? "";
  if (!/^(macOS Software Signing|Software Signing|Apple System|Apple Platform Signing)$/i.test(leaf)) return false;
  const hasRoot = authority.some((a) => /^Apple Root CA$/i.test(a.trim()));
  return hasRoot;
}

export function isApplePlatformDependency(depDisplay: CodeInfo, loadTarget?: string): boolean {
  if (loadTarget !== undefined && isApplePlatformPath(loadTarget)) return true;
  return isApplePlatformAuthority(depDisplay.authority, depDisplay.platformIdentifier);
}

function signatureFactsAvailable(display: CodeInfo): boolean {
  if (display.toolUnavailable !== undefined) return false;
  return display.notSigned || display.identifier !== undefined || display.flagNames.length > 0;
}

function identityLabel(team: string | undefined, display: CodeInfo): string {
  if (team !== undefined) return `Team ID ${team}`;
  if (display.signatureAdhoc || display.linkerSigned) return "ad-hoc (no Team ID)";
  if (display.notSigned) return "unsigned (no Team ID)";
  return "no signing Team ID";
}

/**
 * Pure compatibility decision for one process and one loaded image.
 * The caller handles optional/weak loads separately (a weak load mismatch is a
 * lower-confidence risk, not a deterministic launch blocker).
 */
export function classifyLibraryValidation(
  processDisplay: CodeInfo,
  processEntitlements: EntitlementsInfo,
  dependencyDisplay?: CodeInfo,
  loadTarget?: string,
): LibraryValidationCompatibility {
  if (processDisplay.toolUnavailable !== undefined) return { kind: "unknown", reason: processDisplay.toolUnavailable };
  if (processDisplay.notSigned || !processDisplay.libraryValidationRequired) return { kind: "not-required" };
  if (hasDisableLibraryValidation(processEntitlements)) return { kind: "exception" };
  if (dependencyDisplay === undefined) return { kind: "unknown", reason: "dependency signature was not inspected" };
  if (dependencyDisplay.toolUnavailable !== undefined) return { kind: "unknown", reason: dependencyDisplay.toolUnavailable };
  if (!signatureFactsAvailable(dependencyDisplay)) return { kind: "unknown", reason: "codesign gave no readable facts for dependency" };
  if (isApplePlatformDependency(dependencyDisplay, loadTarget)) return { kind: "platform" };

  if (dependencyDisplay.notSigned) {
    return {
      kind: "incompatible",
      reason: "dependency is not code-signed (no Team ID); library validation rejects non-platform unsigned libraries",
      ...(normalizeTeamId(processDisplay.teamIdentifier) !== undefined
        ? { processTeam: normalizeTeamId(processDisplay.teamIdentifier) as string }
        : {}),
    };
  }

  const processTeam = normalizeTeamId(processDisplay.teamIdentifier);
  const dependencyTeam = normalizeTeamId(dependencyDisplay.teamIdentifier);
  if (processTeam !== undefined && dependencyTeam !== undefined && processTeam === dependencyTeam) {
    return { kind: "same-team", team: processTeam };
  }

  let reason: string;
  if (processTeam === undefined && dependencyTeam === undefined) {
    reason = `process is ${identityLabel(processTeam, processDisplay)} and dependency is ${identityLabel(dependencyTeam, dependencyDisplay)}; library validation requires the same Apple Team ID`;
  } else if (processTeam === undefined) {
    reason = `process is ${identityLabel(processTeam, processDisplay)} but dependency is signed by Team ID ${dependencyTeam}`;
  } else if (dependencyTeam === undefined) {
    reason = `dependency is ${identityLabel(dependencyTeam, dependencyDisplay)} while process is signed by Team ID ${processTeam}`;
  } else {
    reason = `process Team ID ${processTeam} != dependency Team ID ${dependencyTeam}`;
  }
  return {
    kind: "incompatible",
    reason,
    ...(processTeam !== undefined ? { processTeam } : {}),
    ...(dependencyTeam !== undefined ? { dependencyTeam } : {}),
  };
}

interface MismatchIssue {
  processRel: string;
  sourceRel: string;
  depRel: string;
  loadName: string;
  cmd: string;
  reason: string;
  processDisplay: CodeInfo;
  depDisplay: CodeInfo;
  arch: string;
}

function canonicalPath(p: string): string {
  try {
    return realpathSync(p);
  } catch {
    return resolve(p);
  }
}

function relToRoot(root: string, p: string): string {
  const prefix = root.endsWith("/") ? root : root + "/";
  return p.startsWith(prefix) ? p.slice(prefix.length) : p;
}

function flagSummary(display: CodeInfo): string {
  return display.flagNames.length > 0 ? display.flagNames.join(",") : "none";
}

function signatureLabel(display: CodeInfo): string {
  if (display.notSigned) return "unsigned";
  if (display.signatureAdhoc || display.linkerSigned) return "adhoc";
  if (display.authority[0] !== undefined) return display.authority[0];
  return "signed";
}

function teamLabel(display: CodeInfo): string {
  return normalizeTeamId(display.teamIdentifier) ?? "not set";
}

function issueEvidence(issue: MismatchIssue): string[] {
  return [
    `process ${issue.processRel}: flags=(${flagSummary(issue.processDisplay)}) team=${teamLabel(issue.processDisplay)}; ${DISABLE_LIBRARY_VALIDATION}=absent`,
    `load ${issue.sourceRel}${issue.arch !== "" ? ` [${issue.arch}]` : ""} -> ${issue.loadName} (${issue.cmd}) resolves to ${issue.depRel}`,
    `dependency ${issue.depRel}: signature=${signatureLabel(issue.depDisplay)} flags=(${flagSummary(issue.depDisplay)}) team=${teamLabel(issue.depDisplay)}`,
    `mismatch: ${issue.reason}`,
  ];
}

export function runLibraryValidationChecks(ctx: AuditContext, analysis: LibraryValidationAnalysis): void {
  const app = ctx.app;
  if (app === undefined) return;

  const rootReal = app.bundleReal ?? canonicalPath(app.bundlePath);
  const analyzedTargets = new Set<string>();
  for (const target of analysis.targets) analyzedTargets.add(canonicalPath(target.abs));

  const loadsByFrom = new Map<string, LibraryValidationLoad[]>();
  for (const load of analysis.loads) {
    const key = canonicalPath(load.fromAbs);
    const list = loadsByFrom.get(key) ?? [];
    list.push(load);
    loadsByFrom.set(key, list);
  }

  const roots = new Map<string, LibraryValidationTarget>();
  for (const target of [...analysis.executableTargets, ...analysis.targets.filter((t) => t.role === "main" || t.role === "helper-executable")]) {
    const key = canonicalPath(target.abs);
    if (!roots.has(key)) roots.set(key, target);
  }
  if (roots.size === 0 && app.execPath !== undefined && existsSync(app.execPath)) {
    const abs = app.execPath;
    const rel = app.execName !== undefined ? `Contents/MacOS/${app.execName}` : relToRoot(rootReal, abs);
    roots.set(canonicalPath(abs), { abs, rel, role: "main" });
  }

  const displayCache = new Map<string, CodeInfo>();
  const entitlementsCache = new Map<string, EntitlementsInfo>();
  const getDisplay = (abs: string): CodeInfo => {
    const key = canonicalPath(abs);
    const hit = displayCache.get(key);
    if (hit !== undefined) return hit;
    const info = displayInfo(abs, ctx.params);
    displayCache.set(key, info);
    return info;
  };
  const getEntitlements = (abs: string): EntitlementsInfo => {
    const key = canonicalPath(abs);
    const hit = entitlementsCache.get(key);
    if (hit !== undefined) return hit;
    const info = displayEntitlements(abs, ctx.params);
    entitlementsCache.set(key, info);
    return info;
  };

  const gaps: string[] = [];
  const notApplicable: string[] = [];
  const exceptions: string[] = [];
  const blocked = new Map<string, MismatchIssue>();
  const weak = new Map<string, MismatchIssue>();
  let enforcedProcesses = 0;
  let sameTeamLoads = 0;
  let platformLoads = 0;

  for (const root of roots.values()) {
    const processRel = root.rel !== undefined && root.rel !== "" ? root.rel : relToRoot(rootReal, root.abs);
    const processDisplay = getDisplay(root.abs);
    if (processDisplay.toolUnavailable !== undefined) {
      gaps.push(`${processRel}: ${processDisplay.toolUnavailable}`);
      continue;
    }
    if (!signatureFactsAvailable(processDisplay)) {
      gaps.push(`${processRel}: codesign gave no readable signature facts`);
      continue;
    }
    if (processDisplay.notSigned) {
      notApplicable.push(`${processRel} is not signed`);
      continue;
    }
    if (!processDisplay.libraryValidationRequired) {
      notApplicable.push(`${processRel} has no hardened runtime or library-validation flag`);
      continue;
    }

    const processEntitlements = getEntitlements(root.abs);
    if (processEntitlements.error !== undefined && !processEntitlements.present) {
      gaps.push(`${processRel}: entitlements unavailable (${processEntitlements.error})`);
      continue;
    }
    if (hasDisableLibraryValidation(processEntitlements)) {
      exceptions.push(`${processRel} carries ${DISABLE_LIBRARY_VALIDATION}=true`);
      continue;
    }

    const rootKey = canonicalPath(root.abs);
    if (!analyzedTargets.has(rootKey)) {
      gaps.push(`${processRel}: load commands were not analyzed (otool coverage incomplete)`);
      continue;
    }
    enforcedProcesses += 1;

    const visited = new Set<string>();
    const queue: Array<{ key: string; rel: string }> = [{ key: rootKey, rel: processRel }];
    while (queue.length > 0) {
      const current = queue.shift() as { key: string; rel: string };
      if (visited.has(current.key)) continue;
      visited.add(current.key);
      for (const edge of loadsByFrom.get(current.key) ?? []) {
        const depKey = canonicalPath(edge.resolvedAbs);
        const depRel = edge.resolvedRel !== "" ? edge.resolvedRel : relToRoot(rootReal, edge.resolvedAbs);
        if (isApplePlatformPath(edge.name)) {
          platformLoads += 1;
          continue;
        }
        if (!existsSync(edge.resolvedAbs)) {
          gaps.push(`${current.rel} -> ${edge.name}: resolved dependency file is unavailable`);
          continue;
        }
        const depDisplay = getDisplay(edge.resolvedAbs);
        if (depDisplay.toolUnavailable !== undefined) {
          gaps.push(`dependency ${depRel}: ${depDisplay.toolUnavailable}`);
          continue;
        }
        if (!signatureFactsAvailable(depDisplay)) {
          gaps.push(`dependency ${depRel}: codesign gave no readable signature facts`);
          continue;
        }
        if (isMachOFile(edge.resolvedAbs) && !analyzedTargets.has(depKey)) {
          gaps.push(`dependency ${depRel}: load commands were not analyzed (otool coverage incomplete)`);
        }
        if (isApplePlatformDependency(depDisplay, edge.name)) {
          platformLoads += 1;
          if (analyzedTargets.has(depKey)) queue.push({ key: depKey, rel: depRel });
          continue;
        }

        const decision = classifyLibraryValidation(processDisplay, processEntitlements, depDisplay, edge.name);
        if (decision.kind === "platform") {
          platformLoads += 1;
          if (analyzedTargets.has(depKey)) queue.push({ key: depKey, rel: depRel });
          continue;
        }
        if (decision.kind === "same-team") {
          sameTeamLoads += 1;
          if (analyzedTargets.has(depKey)) queue.push({ key: depKey, rel: depRel });
          continue;
        }
        if (decision.kind === "unknown") {
          gaps.push(`${current.rel} -> ${depRel}: ${decision.reason}`);
          continue;
        }
        if (decision.kind === "incompatible") {
          const issue: MismatchIssue = {
            processRel,
            sourceRel: current.rel,
            depRel,
            loadName: edge.name,
            cmd: edge.cmd,
            reason: decision.reason,
            processDisplay,
            depDisplay,
            arch: edge.arch,
          };
          const issueKey = `${processRel}\0${current.rel}\0${depRel}\0${edge.name}\0${edge.cmd}\0${decision.reason}`;
          if (edge.cmd === "LC_LOAD_WEAK_DYLIB") weak.set(issueKey, issue);
          else blocked.set(issueKey, issue);
          continue;
        }
        if (analyzedTargets.has(depKey)) queue.push({ key: depKey, rel: depRel });
      }
    }
  }

  const blockedIssues = [...blocked.values()];
  const weakIssues = [...weak.values()];
  const uniqueGaps = [...new Set(gaps)];
  const hint =
    `Sign the process and every embedded non-platform dependency with the same Apple Team ID (Developer ID for distribution), ` +
    `or use ${DISABLE_LIBRARY_VALIDATION}=true only for an intentional local/plugin configuration. ` +
    `get-task-allow is not a library-validation exemption.`;

  if (blockedIssues.length > 0) {
    const evidence = blockedIssues.slice(0, 2).flatMap(issueEvidence);
    ctx.collector.add({
      ...fail(
        "sign.library-validation",
        S,
        `Static dyld library-validation launch blocker (inferred; target not launched): ${blockedIssues.length} required embedded dependency load(s) are not Apple platform and do not share a Team ID with the hardened-runtime process, and ${DISABLE_LIBRARY_VALIDATION} is absent. dyld rejects this before main; this is a static inference, not a confirmed runtime failure.`,
        evidence,
        hint,
      ),
      basis: "inferred",
    });
  } else if (weakIssues.length > 0) {
    const evidence = weakIssues.slice(0, 2).flatMap(issueEvidence);
    ctx.collector.add({
      ...warn(
        "sign.library-validation",
        S,
        `Statically inferred library-validation risk (target not launched): ${weakIssues.length} optional (weak) embedded load(s) are not Apple platform and do not share a Team ID with the hardened-runtime process, without ${DISABLE_LIBRARY_VALIDATION}. Weak loads may be skipped or rejected at runtime; confirm with a separate launch test.`,
        evidence,
        hint,
      ),
      basis: "inferred",
    });
  }

  if (weakIssues.length > 0 && blockedIssues.length > 0) {
    const evidence = weakIssues.slice(0, 2).flatMap(issueEvidence);
    ctx.collector.add({
      ...warn(
        "sign.library-validation-risk",
        S,
        `Statically inferred optional-load risk: ${weakIssues.length} weak embedded dependency load(s) also have a Team ID mismatch.`,
        evidence,
        hint,
      ),
      basis: "inferred",
    });
  }

  if (uniqueGaps.length > 0 && blockedIssues.length === 0 && weakIssues.length === 0) {
    ctx.collector.add({
      ...unknown(
        "sign.library-validation",
        S,
        "Hardened-runtime library-validation compatibility could not be fully determined; unreadable signing or load-command input is unknown, not a pass.",
        uniqueGaps.slice(0, 6),
        "Re-run with the full macOS Command Line Tools and inspect the referenced images with codesign/otool.",
      ),
      basis: "unknown",
    });
    return;
  }

  if (uniqueGaps.length > 0) {
    ctx.collector.add({
      ...unknown(
        "sign.library-validation-coverage",
        S,
        `${uniqueGaps.length} library-validation input(s) could not be fully inspected; the primary finding covers only the readable images.`,
        uniqueGaps.slice(0, 4),
      ),
      basis: "unknown",
    });
  }

  if (blockedIssues.length > 0 || weakIssues.length > 0) return;

  if (exceptions.length > 0 || enforcedProcesses > 0) {
    const parts = [
      `${enforcedProcesses} enforced process(es)`,
      `${sameTeamLoads} same-Team load(s)`,
      `${platformLoads} platform load(s)`,
      `${exceptions.length} exception process(es)`,
    ];
    const evidence = exceptions.slice(0, 4).map((e) => `exception: ${e}`);
    ctx.collector.add({
      ...pass(
        "sign.library-validation",
        S,
        exceptions.length > 0 && sameTeamLoads === 0 && platformLoads === 0
          ? `Hardened-runtime library validation is permitted by ${DISABLE_LIBRARY_VALIDATION}: ${exceptions.join("; ")}.`
          : `Hardened-runtime library validation compatible (static): ${parts.join(", ")}; no non-platform Team ID mismatch was found on analyzed embedded load commands.`,
        evidence,
      ),
      basis: "inferred",
    });
    return;
  }

  ctx.collector.add({
    ...info(
      "sign.library-validation",
      S,
      `Library-validation compatibility not applicable: no analyzed process requires library validation${notApplicable.length > 0 ? ` (${notApplicable.slice(0, 3).join("; ")})` : ""}. Ordinary ad-hoc/unsigned development bundles without hardened runtime or the library-validation flag are not blocked by this check.`,
    ),
    basis: "inferred",
  });
}
