# RepoCleanroom 0.2.0
Native Rust local working-tree privacy preflight. Reports only redacted relative filename, line and category; never matching scalar, raw credential or snippet. No Python, Git operation, upload, cleanup, validation or network.

[Русский README](README.ru.md)

    cargo build --release --features gui
    cargo run --features gui -- --gui
    cargo run -- ./project --json
    cargo run -- ./project --fail-on-findings --json --output review.json
    cargo test --all-features --locked

Run repocleanroom.exe --gui after Windows release build. Native egui accepts explicit local working-tree path, bounded background review/cancel, category/path filtering and new-only redacted JSON export. No matching content displayed. CLI configurable entry/file/total/findings bounds.

Review signals: private-key headers, common provider-token shapes, auth headers, credential-bearing URLs, JWT-like and access-key-like strings, secret-like assignments (ordinary placeholders/env references excluded), email markers (example domains and GitHub noreply excluded from content findings), user home and common absolute local paths. Filename patterns, obvious email/credential/high-entropy names, generic secret assignments and known sensitive files/directories are metadata-only findings; those names are redacted and the files/directories not opened or traversed. Named .env example/sample/template/dist may be reviewed. Links, reparse points, offline placeholders, hardlinks and nonregular entries not content-read. No remote verification.

Default limits: 50,000 entries, depth 64, 1 MiB per file, 64 MiB total text read, 10,000 retained findings; adjustable caps 300,000 entries, 4 MiB per file, 256 MiB total and 50,000 findings. Counts include clipped findings; cancellation/limits/unsupported/unreadable entries reported. UTF-8/UTF-16 BOM text; binary and archive formats skipped. Ordinary ancestors and file state checked. Windows UNC refused; no Git history/index/commit author/tag/reflog/remote inspection. Trusted stable directory only; not a hardened concurrent filesystem sandbox.

Heuristic review signals are not proof of exposure, complete secret detection or permission to publish. Secrets in uncommon names, binary/obfuscated/multiline data, Git history or artifacts may evade checks; false positives possible. Relative names may still be identifying despite known-marker masking; review before sharing. Explicit new-only export, never overwrite; failed export can leave a new partial report. If a real credential is exposed, remove it using your own workflow and rotate separately; this tool does neither.

CLI default 0 for a produced report; --fail-on-findings returns 1 for review signals, 2 for incomplete/unreadable/oversized selected text or clipped findings. Errors 2. MIT.

**Native 0.2.0 migration**: the prior Python 0.1.0 implementation remains available for rollback. The new build does not use Python at runtime. Windows runtime and visual GUI testing remain unverified.

[Native 0.2.0 source archive](RepoCleanroom-0.2.0-native-source.zip)
