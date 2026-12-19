# Validation

What has and has not been checked for the 0.2.1 release candidate. Evidence is stated as executed, not implied. 0.2.1 is not yet published or tagged; 0.2.0 remains the latest public release.

## 0.2.1 release candidate gates (executed locally)

- `npm ci && npm test`: TypeScript strict build plus the full `node --test` suite (124 tests, 0 failures, 0 skipped) on macOS arm64 (Darwin 27.3.0), under both Node 22.23.0 and Node 24.16.0. Coverage includes synthetic healthy/broken ASAR, ZIP confinement and CRC, output overwrite protection, binary plists, fixed host-tool routes, signer classification, timeout and unknown handling, HTML injection, native load-command resolution, updater metadata limits and redaction, the non-mounting DMG route, strict-mode exits, and repository hygiene (no private paths in tracked files).
- 0.2.1 regression coverage: embedded Info.plist build-host paths (not only values that start with the path), helper app executables in architecture/path/hash coverage, full-architecture parity for native modules, `otool` reads of helper names containing parentheses through a private safe-name symlink, and the hardened-runtime/library-validation diagnostic (required vs weak loads; same-Team Developer ID, cross-Team, Apple platform/system libraries, ordinary ad-hoc development, `disable-library-validation=true`, `get-task-allow` non-exemption, and unknown/unanalyzed coverage).
- Independent false-positive review of `sign.library-validation`: reviewed the parser, pure classifier, load-resolution integration and entitlement checks, and probed boundary cases (`library-validation`-only flag, same-Team Developer ID, Apple platform authority without a `Platform identifier`, `/Library/Apple` paths, whitespace Team IDs, ordinary ad-hoc builds, weak loads, explicit exceptions, missing/unreadable input). The built CLI was run read-only against the two preserved ConsoleLab artifacts and seven installed third-party macOS apps; every valid-ad-hoc, Developer ID or exception configuration passed with no mismatch finding, and the ConsoleLab broken fixture was the only library-validation failure. No false-positive defect was found; no diagnostic code changed during reconciliation. This is a bounded local review, not a proof for every bundle layout.
- Plist parser tests use committed fixtures instead of installed apps, so the suite is self-contained.
- `npm run ci:strict-smoke`: the built CLI against throwaway fixtures. Unreadable DMG: default exit 0, `--strict` exit 6, `--strict --fail-on never` exit 3. Unsigned skeleton app: exit 2 with and without `--strict` (failures outrank unresolved findings).
- `npm run release:check`: `package.json`, `package-lock.json`, `dist/cli.js --version`, and `CHANGELOG.md` agree on 0.2.1; the `npm pack --dry-run` tarball contains 44 files (only `dist`, `samples`, and top-level docs), has no private machine paths, and excludes `src`, `test`, `scripts`, `.github` and private receipt directories. The same check passes locally with an expected `--tag v0.2.1` tag check; no tag was created.
- `npm pack`: two consecutive packs produced byte-identical tarballs (SHA-256 values are recorded in the owner approval packet outside this tree). The tarball installed into an isolated `--prefix` outside the tree with install scripts disabled; both `shipcheck` and `shipcheck-mac` reported `0.2.1` and audited a synthetic bundle. grep of tracked files and tarball contents found no private account name, email, proprietary tooling references or non-placeholder `/Users/<name>` path.
- `git diff --check` and repository hygiene tests pass on the reconciled release-candidate commit.
- GitHub Actions (`.github/workflows/ci.yml`, macOS, Node 22 and 24) runs the same three commands. 0.2.1 has not been run through hosted CI; see the owner approval packet for the required pre-tag hosted verification.

## 0.2.0 release evidence (historical, public base)

- `npm ci && npm test`: 105 tests, 0 failures, 0 skipped on macOS arm64 under Node 22.23.0 and Node 24.16.0 (local runs at the 0.2.0 release).
- `npm run ci:strict-smoke` and `npm run release:check` passed locally under Node 22 and 24.
- Hosted GitHub Actions run [41285327402](https://github.com/Bsibz/shipcheck/actions/runs/41285327402) passed macOS Node 22 and 24 at `b2399ef75cfe8db667fc39bbacaf97412588e932` (105 tests per hosted job, strict smoke, release check). This is evidence for that commit, not for 0.2.1.
- The 0.2.0 npm tarball was installed into an isolated `--prefix`; both commands reported `0.2.0`.

## Real-world exposure

- One real Electron app, audited as an installed bundle on one Apple-silicon Mac, plus one real DMG container (metadata only). No other third-party apps, Intel Macs, or older macOS releases have been exercised as release evidence. Those receipts are private and are not included here.
- Two preserved ConsoleLab iGreenLight artifacts were audited read-only on one Apple-silicon Mac with 0.2.1: the broken ad-hoc hardened-runtime build (0.2.0 reported `warnings` with 0 failures; 0.2.1 reports `sign.library-validation` `fail` with `basis: inferred` and 1 failure, verdict `failures`) and the repaired local build carrying `com.apple.security.cs.disable-library-validation` (0 failures; `sign.library-validation` `pass` with `basis: inferred`, verdict `warnings`). ShipCheck did not launch either artifact. Runtime failure/pass confirmation for the ConsoleLab repair came from separate ConsoleLab gate evidence and OS crash reports, not from ShipCheck.
- No inspected app was ever launched, mounted, installed, signed, or notarized by ShipCheck.

## Known limits

- Static analysis cannot prove Electron ABI compatibility, runtime dynamic loading, working update delivery, malware absence, clean-Mac launch, notarization acceptance, or a successful customer install.
- `sign.library-validation` is a static correlation of load commands, entitlements and codesign facts. It labels predicted dyld rejection as `inferred` (never a confirmed runtime failure), does not model `dlopen`/`DYLD_*` behavior, and a `pass` does not prove the app launches. Platform authority labels and `Platform identifier` parsing were exercised on macOS 27.3.0 only.
- Native dependency resolution is bounded (600 images, 1 MiB tool output per image); intermediate-loader runpaths and dynamic loading are not modeled. Helper paths containing parentheses are read through a private safe-name symlink; if that alias cannot be created or read, coverage stays UNKNOWN rather than passing.
- Updater coverage is field inspection of local sidecar files only: no feed fetch, artifact association, signature verification, or publisher trust.
- DMGs get container metadata only; payload checks need a separate `.app` or ZIP.
- Bundle snapshots are not atomic; do not mutate an artifact during inspection. ZIP identity changes are detected by inode/size/mtime; an adversary who preserves metadata is out of scope.
- Host tools run unsandboxed with a minimal environment. There is no lint script configured.
- Node 22 and 24 are the tested runtimes; older Node versions are unsupported.
