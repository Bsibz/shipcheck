# ShipCheck

A local, read-only release artifact audit for macOS and Electron teams. Inspect a `.app`, release ZIP, or DMG container and turn evidence into a terminal verdict, JSON receipt, or standalone HTML report.

ShipCheck is a preflight, not a launch test or release certificate. It never launches the inspected application. A clean report means no warning or failure was detected within the selected checks. Unknown and skipped checks are still unresolved, and they are not passes.

**Version documented: 0.2.2.** This is a documentation-only release; it changes no CLI source, checks, or runtime behavior from 0.2.1. `0.2.1` was published on npm and on [GitHub release `v0.2.1`](https://github.com/Bsibz/shipcheck/releases/tag/v0.2.1) at commit [`7b736fe`](https://github.com/Bsibz/shipcheck/commit/7b736fefe7f89a2de4c92fde780c16385be766b0) on 2026-12-22; its npm tarball SHA-256 is `d3bf78bce0e43c02e63789775f131aeb73eadd626e95a6f8f280227f502e6f25`. Hosted macOS CI passed on `main` (run [50953672150](https://github.com/Bsibz/shipcheck/actions/runs/50953672150)) and the `v0.2.1` tag (run [50953810280](https://github.com/Bsibz/shipcheck/actions/runs/50953810280)) for Node 22 and 24, with 135 tests. Check the npm registry and [GitHub releases](https://github.com/Bsibz/shipcheck/releases) for the current `latest` version, publication dates, and 0.2.2 status. The 0.x line follows semver's "anything may change" rule: report JSON fields, finding IDs and flags can still change between minor versions, so pin an exact version in CI. Validation includes synthetic fixtures, sanitized ConsoleLab signing-field fixtures, one real Electron app, and a read-only survey of 40 installed app bundles on one Apple-silicon Mac; expect rough edges on bundle layouts we have not seen, and please file them. See [VALIDATION.md](VALIDATION.md) for evidence boundaries.

**See the sample report:** [HTML](samples/sample-report.html) · [JSON](samples/sample-report.json) · [Markdown](samples/sample-report.md) · [text](samples/sample-report.txt). It is real CLI output on a synthetic, unsigned `Demo.app` fixture: verdict `failures` (exit 2), 3 pass · 6 info · 3 warn · 3 fail · 3 unknown · 2 skipped. The synthetic fixture demonstrates report behavior and is not a claim about any shipping product.

## Install

Requires macOS, Node.js 22 or newer (CI expectation: Node 22 and 24 on macOS), and Apple's standard command-line inspection tools (`codesign`, `lipo`, `otool`, `xattr`, `file`, `hdiutil`). No runtime npm dependencies.

The npm package is `shipcheck-mac`; it provides both the `shipcheck` and `shipcheck-mac` commands. (`shipcheck` on npm belongs to an unrelated project, so this package uses a different name. If both are installed globally, use `shipcheck-mac` to disambiguate.)

### From npm

```sh
npm install -g shipcheck-mac@0.2.2
shipcheck /Applications/Example.app
```

Or run the version-pinned command without a global install:

```sh
npx shipcheck-mac@0.2.2 /Applications/Example.app
```

`0.2.2` is a documentation-only update to the 0.2.1 CLI. Pin the exact version you have verified; check the [npm registry](https://www.npmjs.com/package/shipcheck-mac?activeTab=versions) and [GitHub releases](https://github.com/Bsibz/shipcheck/releases) for available versions and publication dates.

### Source and issues

Source and issue tracker: <https://github.com/Bsibz/shipcheck>.

## Use

```sh
shipcheck /Applications/Example.app
shipcheck /Applications/Example.app --format text --json receipt.json --html report.html
shipcheck ~/Downloads/Example-mac.zip --format json --out receipt.json
shipcheck /Applications/Example.app --asar-depth files --hashes all
shipcheck release/Example.app --update-metadata release/latest-mac.yml
shipcheck release/Example.app --update-metadata release/appcast.xml
shipcheck release/Example.dmg --format json
shipcheck --help
```

CI gate example (fails the job on warnings and on any unresolved check):

```sh
shipcheck build/Example.app --format json --out receipt.json --fail-on warn --strict
```

Exit codes are documented under [CI exit codes](#ci-exit-codes). The included GitHub Actions workflow, `.github/workflows/ci.yml`, runs on macOS runners with Node 22 and 24. Hosted runs passed for 0.2.1 on `main` and the `v0.2.1` tag (see release facts above). Workflow configuration alone is not execution evidence: verify successful jobs and the checked-out commit in [GitHub Actions](https://github.com/Bsibz/shipcheck/actions) for 0.2.2 or any later commit. See [VALIDATION.md](VALIDATION.md).

## Reports

JSON is the receipt. It carries the verdict (`clean`, `warnings`, or `failures`), each finding's status, and an evidence class (`verified`, `inferred`, or `unknown`). Text, Markdown, and HTML are renderings of that same receipt. They do not add a certification. HTML phrases such as "Not ready to ship" are display copy for the verdict enum.

`--format` chooses stdout. `--out` writes that same format. `--json` and `--html` can write the other renderings from the same run. One command, one audit.

`clean` and exit code 0 mean no warning or failure under the selected policy. Unknown and skipped checks can still be present. Text prints `UNRESOLVED` on the line after `VERDICT`. Markdown uses a purple mark for that case and keeps the green mark for a clean receipt with nothing unresolved. HTML uses the purple "coverage incomplete" verdict. Exit code 0 is not authority to ship.

Core inspection needs no upload, credentials, or network service. `--gatekeeper` opts into spctl assessment and `--stapler` opts into ticket validation; either may contact Apple. By default Gatekeeper remains UNKNOWN. Local Gatekeeper observations reflect this machine's policy and cache; they cannot certify a fresh customer Mac.

## Evidence and coverage

- Bundle ID, name, version/build, minimum OS and executable identity.
- Main/helper/native architectures, code signature verification, authority/team, hardened runtime and embedded entitlements.
- Local notarization/stapling evidence and Gatekeeper assessment where available.
- ASAR header/inventory and declared integrity records; optional per-file verification.
- Bounded native load-command inspection: main/helper executables, frameworks, native extensions and files with execute bits; missing path candidates and deployment-target declarations.
- Hardened-runtime/library-validation compatibility: correlates hardened-runtime or `library-validation` flags, `com.apple.security.cs.disable-library-validation`, resolved embedded Mach-O dependencies, Apple platform binaries/system paths, signing identities and Team IDs.
- Executable/resource SHA-256 fingerprints, visible updater metadata, build-host paths and provenance inconsistencies.

**VERIFIED** means observed by a local read or system tool, within its stated scope. **INFERRED** means a heuristic interpretation. **UNKNOWN** means evidence was insufficient. A valid signature alone does not prove Developer ID distribution, notarization, runtime correctness, updater delivery, or buyer readiness.

The `sign.library-validation` finding is static and read-only. When a hardened-runtime process without `com.apple.security.cs.disable-library-validation` loads a required embedded non-platform Mach-O with no shared Team ID (for example an ad-hoc main and ad-hoc embedded framework, or a cross-Team dependency), it reports a `fail` with `basis: inferred` and states that the target was not launched. That is a static dyld-compatibility diagnosis, not a confirmed runtime failure or crash receipt. Weak (`LC_LOAD_WEAK_DYLIB`) mismatches are reported as inferred warnings instead of deterministic blockers. Apple platform paths and platform-signed libraries, same-Team Developer ID builds and explicit `disable-library-validation=true` exceptions are accepted; `get-task-allow` is not a library-validation exemption. Ordinary ad-hoc/unsigned development bundles without hardened runtime or the `library-validation` flag are reported as not applicable.

Native dependency resolution is static and incomplete (600 images, 1 MiB tool output per image): intermediate-loader runpaths, actual loading process, dynamic loading, target-file architecture, Electron ABI compatibility, and hardware behavior require separate runtime tests. Per-slice paths are kept separate; sibling platform/architecture variants of one logical native module are grouped before macOS parity is judged, and unlabelled thin-file architecture remains uncertain. Recognized foreign-platform (PE/ELF) `.node`/`.dylib` payloads are reported as informational and excluded from macOS architecture parity; unrecognized or unreadable non-Mach-O payloads and capped/failed tool reads stay UNKNOWN. Presence is a candidate, never a successful load. An updater file proves its presence, not a working feed. Metadata and provenance labels are declarations unless corroborated.

## Local updater metadata and DMG limits

`--update-metadata FILE` inspects up to eight explicit local sidecars (256 KiB each). Conventional latest-mac.yml block fields cover version, files/URL, SHA-512 digest shape and positive size; legacy path/sha512 is recognized too. Appcast inspection covers ordinary RSS items/enclosures using the conventional Sparkle namespace, item-level or legacy enclosure versions, URL, length and EdDSA signature shape. Resources/latest-mac.yml and Resources/appcast.xml are also discovered locally. Feed URLs, tokens, keys and metadata values are redacted; metadata filenames and the SHA-256 of the bytes read are included.

These are field observations (INFERRED), not full YAML/XML validation. Alternate layouts, DTD/entities, CDATA, files over the cap and unreadable/symlinked metadata remain UNKNOWN. No artifact hash comparison, version matching to the input app, manifest/EdDSA signature verification, key trust, publisher binding or feed fetch is performed. Signatures and digests can have the expected shape and still be wrong. Squirrel/config/feed presence is a hint; absence does not prove updates are broken. Delivery stays UNKNOWN. Field shapes are based on [electron-builder metadata](https://www.electron.build/v26/docs/features/auto-update/) and [Sparkle appcasts](https://sparkle-project.org/documentation/publishing/).

DMGs receive **container metadata only** through a fixed local `/usr/bin/hdiutil imageinfo -plist -stdinpass` route. Only one absolute regular-file argument is accepted; source symlinks/devices/URLs are refused, and file identity is checked around the tool call. No attach/mount, extraction, checksum verification or image hash is performed. Bundle signatures, notarization, architectures and payload correctness stay UNKNOWN; supply a separate .app or ZIP to inspect those. Encrypted, unsupported, unreadable or failed-tool results remain UNKNOWN. No fresh-Mac DMG install/launch proof is claimed. Host tools run outside an OS sandbox; inspection is non-atomic and does not defend against hostile concurrent rewrites preserving file identity.

## CI exit codes

| Exit | Meaning |
| --- | --- |
| 0 | No warning or failure under the selected policy. Unknown and skipped checks can still be present. |
| 1 | Warnings |
| 2 | Failures, or warnings with `--fail-on warn` |
| 3 | Invalid usage/input |
| 4 | Unsupported environment/missing required tools |
| 5 | Output/internal error |
| 6 | Recorded UNKNOWN/skipped findings remain under `--strict` |

Use `--strict` for CI that must reject every recorded UNKNOWN/skipped finding. Failures and warnings retain exits 2/1 (warnings become 2 with `--fail-on warn`); otherwise unresolved findings exit 6. Default behavior and human-readable verdicts are unchanged. Strict mode counts all recorded gaps, including offline Gatekeeper, updater delivery, and container-only DMG payload coverage, so zero may be unattainable within a static audit. It does not prove unrecorded checks or runtime behavior. `--strict --fail-on never` is rejected with usage exit 3.

`--fail-on never` suppresses finding-based failure exits for report collection; usage/environment/output errors still matter. Preserve the receipt and inspect coverage, rather than treating exit zero as shipping authority.

```sh
shipcheck build/Example.app --format json --out receipt.json --fail-on warn
```

Example job for your own app repository (macOS runner required; pin the package version you have verified is listed in the registry):

```yaml
- run: npx --yes shipcheck-mac@0.2.2 build/Example.app --format json --out receipt.json --fail-on warn --strict
```

## Security and privacy

Inspected app code is never executed. Artifact contents are treated as untrusted. ZIPs are handled in disposable local scratch space; the source archive remains unchanged. Output files must be new: existing destinations are refused by default to protect artifacts and prior evidence. `--force` permits replacing an ordinary report file; artifact paths, symlinks and hard links remain protected. Use a fresh filename for each run.

Reports can contain local paths, signing identity, identifiers and hashes. Review and sanitize receipts before sharing them. ShipCheck does not collect credentials or print updater configuration contents.

No signature, quarantine, entitlement, trust setting or inspected file is intentionally changed. Never select an output destination inside the inspected app or over the input ZIP.

## Development

From a source checkout:

```sh
npm ci          # installs dev dependencies and compiles dist/cli.js
npm test
node dist/cli.js --version
```

To build and install a local tarball instead of using npm (for unreleased or local changes; this is not the installation path for published releases):

```sh
npm ci && npm pack                                  # creates shipcheck-mac-0.2.2.tgz
npm install --prefix ~/shipcheck-prefix ./shipcheck-mac-0.2.2.tgz
~/shipcheck-prefix/node_modules/.bin/shipcheck --version
```

Test and sample commands:

```sh
npm test
node --test test/acceptance.test.mjs
npm run ci:strict-smoke   # exit-code proof for --strict against the built CLI
npm run release:check     # version/lockfile/changelog/tarball consistency
npm run samples
```

`samples/sample-report.html` and its text, JSON, and Markdown companions are the CLI's output on a generated, unsigned `Demo.app` fixture. Paths and the host label are normalized. Regenerate them with `npm run samples`. Synthetic failures demonstrate report behavior and are not claims about any shipping product. Fixtures are synthetic or sanitized signing-field captures; no inspected app is launched.

## Scope

ShipCheck supplies repeatable evidence for a release review. It does not sign, notarize, staple, or rebuild anything, and it does not certify App Store acceptance or customer launch success.

## Optional: done-for-you help

Optional fixed-scope Mac/Electron release services from Night Build Co — a focused diagnosis, a scoped repair, and a release preflight audit with a prioritized fix list — are separate from this MIT-licensed CLI, which is fully usable without them. Scope, exact price, turnaround, and availability are confirmed in writing before any payment, and availability is currently closed. No service includes signing, notarizing, stapling, or rebuilding, and none guarantees Apple acceptance or a clean verdict.

## License

[MIT](LICENSE). See [SECURITY.md](SECURITY.md) to report a vulnerability and [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.
