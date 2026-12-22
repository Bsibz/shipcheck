# Changelog

All notable changes are recorded here. Versions follow [semver](https://semver.org/); while the major version is 0, minor releases may change report fields, finding IDs and flags.

## [0.2.2]

Documentation-only update. No CLI source, checks, report schema, or runtime behavior changed from 0.2.1; publication status and dates are recorded separately by the npm registry and GitHub releases.

### Changed
- README leads with npm installation, links the sample report with its verdict and counts near the top, records verified 0.2.1 release facts (npm `latest`, GitHub release `v0.2.1`, commit, tarball SHA-256, hosted CI runs), and keeps source-built tarball instructions in the Development section. Optional-service wording now states that availability is currently closed.
- Samples regenerated with the 0.2.2 version string; findings, counts, evidence classes and statuses are unchanged from 0.2.1.
- VALIDATION records the verified 0.2.1 publication facts and the docs-only scope of this candidate.

## [0.2.1]

These changes close false-pass, false-unknown and false-positive gaps found during release-audit preparation. This entry describes version contents, not publication status or a publication date; registry availability and GitHub release records establish those separately.

### Added
- `sign.library-validation` detects the hardened-runtime failure class where a process signed for library validation (hardened runtime or explicit `library-validation` flag) has no `com.apple.security.cs.disable-library-validation` exception and loads an embedded non-platform Mach-O without a matching Apple Team ID. This covers the demonstrated ad-hoc main + ad-hoc WebRTC framework launch blocker and cross-Team dependencies. Findings are read-only and static (`basis: inferred`, target not launched, not a confirmed runtime failure); required loads are blockers while weak/optional loads are inferred warnings. Apple platform/system libraries, same-Team Developer ID builds and explicit exceptions are accepted; `get-task-allow` is not treated as an exemption. Sanitized ConsoleLab, Developer ID, Apple-platform and ad-hoc development fixtures carry focused tests.
- Hardened-runtime parser facts include the explicit `library-validation` flag and `Platform identifier` from `codesign -d`.
- Package metadata declares the public repository, homepage and issue tracker; `npm run release:check` verifies `repository.url`.
- The npm tarball includes `CONTRIBUTING.md`, so README links resolve inside the package, and the README's optional-service section describes fixed-scope diagnosis, scoped repair, and release preflight without stale pricing or publication-status claims.

### Fixed
- Foreign-platform PE/ELF `.node`/`.dylib` payloads (Windows/Linux extension bundles, optionalDependencies, cross-platform prebuilds) no longer fail `arch.native-modules` as unreadable Mach-O files and no longer become an UNKNOWN `native.foreign-payloads` gap. They are reported as informational `native.foreign-platform` and excluded from macOS parity.
- Sibling architecture variants of one logical native module (`prebuilds/darwin-x64` + `darwin-arm64`, `_platform_specific/mac_x64` + `mac_arm64`, `darwin/x64` + `darwin/arm64`, `reflink-darwin-x64` + `reflink-darwin-arm64`) are grouped before parity is judged. A module that still lacks one app architecture after grouping fails as before.
- `bundle.helper-metadata` compares only Electron-style helpers directly under `Contents/Frameworks`. Independent nested helper apps owned by embedded frameworks or sub-apps (Sparkle's `Updater.app`, Computer Use helpers, framework-internal Electron Helpers) no longer trigger false "stale or mixed build tree" warnings.
- Weak (`LC_LOAD_WEAK_DYLIB`) dependencies outside the bundle and modeled system roots are reported as informational `native.optional-external` (`basis: inferred`) instead of warning `native.host-paths`/`native.absolute-targets` findings. Apple developer-tool paths `/Library/Developer/` and `/Applications/Xcode` are classified as absolute paths, not build-host paths.
- Architecture reporting counts every excluded foreign-platform payload for foreign-only prebuild trees, and still records `arch.native-payloads` as UNKNOWN when unrecognized native bytes appear alongside an unrelated module parity failure.
- Info.plist build-host paths embedded mid-sentence (for example in `NSHumanReadableCopyright`) were reported as clean. The scan now matches the path substring and no longer calls the plist "free of generator-host paths".
- Helper app executables (`MyApp Helper (GPU)` etc.) were omitted from architecture parity, path scanning and the SHA-256 inventory. They are now included, so a single-arch helper in a universal app is a warning and a leaked build path in a helper is reported.
- `otool` truncated helper paths at the first `(`, leaving every standard Electron helper as UNKNOWN. Load commands are now read through a private symlink with a safe name; the artifact is untouched.
- Native-module parity used "any app architecture" overlap. A universal app with a single-arch `.node` module passed. Every app architecture must now be covered by the module.
- `x86_64h` is treated as the x86_64 loader family in parity checks.
- Plist parser tests use committed fixtures instead of installed `/Applications` apps, and first-customer path fixtures are sanitized for repository hygiene.

## [0.2.0] - 2026-11-01

First public release. Earlier internal milestones (0.1.0, 0.2.0-rc.0) were never published.

### Added
- Read-only audit of `.app` bundles, release ZIPs, and DMG containers with text, JSON, Markdown, and standalone HTML reports.
- Checks: bundle identity, code signature and signer classification, hardened runtime and entitlements, local notarization/stapling evidence, opt-in Gatekeeper (`--gatekeeper`) and stapler (`--stapler`), architectures, ASAR header/inventory/integrity, bounded native load-command inspection, executable and resource SHA-256 fingerprints, build-host path leaks.
- Local updater metadata inspection (`latest-mac.yml`, Sparkle appcast) with redaction; field shapes only, no feed fetch or signature verification.
- DMG container metadata via a fixed, non-mounting `hdiutil imageinfo` route.
- Evidence classes (VERIFIED / INFERRED / UNKNOWN); unknown and skipped checks are reported as unresolved, never as passes.
- `--strict`: exit 6 when recorded UNKNOWN/skipped findings remain, after failure (2) and warning (1) precedence; rejected with `--fail-on never` (exit 3).
- macOS GitHub Actions workflow (Node 22 and 24, green on hosted runners): build, tests, strict-mode exit-code smoke test, and a release-readiness check.
- `npm run release:check`: verifies `package.json`, lockfile, `dist/cli.js --version`, this changelog, an optional git tag, and the npm tarball contents agree and carry no private paths.

### Notes
- npm package name is `shipcheck-mac` (the `shipcheck` name belongs to an unrelated project); the installed commands are `shipcheck` and `shipcheck-mac`.
- Requires Node.js 22 or newer.
- Validation covers synthetic fixtures and one real Electron app on one Apple-silicon Mac. See VALIDATION.md.
