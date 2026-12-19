# Library-validation fixtures

Sanitized regression inputs for the hardened-runtime/library-validation
diagnostic. Paths are normalized to `/Applications/...`; hashes are synthetic or
captured identifiers only. No real user home, machine path, or crash report is
included.

- `consolelab-*`: field values captured from the preserved ConsoleLab iGreenLight
  broken artifact (ad-hoc main and WebRTC framework, no library-validation
  exception) and the repaired local artifact (same signatures plus the local
  `com.apple.security.cs.disable-library-validation` entitlement).
- `developer-id-*`: synthetic valid same-Team build and cross-Team mismatch.
- `apple-platform-dependency.codesign.txt` and
  `apple-library-validation.codesign.txt`: Apple platform signing fields
  captured from macOS system binaries, sanitized.
- `adhoc-development-main.codesign.txt`: ordinary local ad-hoc signature without
  hardened runtime or library validation.

These files are data only. The diagnostic never launches an inspected app.
