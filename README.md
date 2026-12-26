# RepoCleanroom

**Preview 0.1.0** — [Download the complete source tree (ZIP)](RepoCleanroom-0.1.0-source.zip). Extract the archive before running the instructions below. The package includes tests and all nested files.


**Review a working tree before publishing it.** RepoCleanroom inspects selected local source/configuration text for likely credential patterns and local-identity markers. Findings contain only a redacted relative filename, line number and category — never the matching scalar value or source snippet. No upload, Git operation or cleanup is performed.

[Русский README](README.ru.md)

## Run

Python 3.10+; optional Tkinter for the native desktop GUI. No third-party dependencies.

```powershell
python -m repocleanroom --gui
python -m repocleanroom "D:\\Projects\\Example"
python -m repocleanroom "D:\\Projects\\Example" --json
python -m repocleanroom "D:\\Projects\\Example" --fail-on-findings --json
```

Run from this repository's directory. Windows users with Python/Tkinter can open launch.pyw. Choose a local working-tree folder, run a cancellable background review, filter the category-only results and export a redacted JSON report to a **new** file if explicitly requested. Default exit code is 0 for a successfully produced report. With --fail-on-findings, exit 1 denotes review signals and exit 2 denotes scan truncation, cancellation, unreadable/oversized selected text or clipped findings.

## What is reviewed

- Common credential-like patterns: private-key header markers, token-like prefixes for several popular services, access-key-like strings, JWT-like strings, authentication headers, credential-bearing URLs, and secret-like assignments. Ordinary placeholder/reference values in assignments are conservatively excluded. Pattern matches are never validated or contacted.
- Email address markers (obvious example domains and GitHub noreply excluded). An email is a review signal; it is not automatically personal or unwanted.
- Account-specific home paths, Windows drive paths and common absolute POSIX path roots.
- Sensitive filenames/directories and suspicious names: these are **metadata-only findings**. Common private-key/credential files, .env except named example/sample/template variants, and sensitive directories are excluded without opening their contents. Recognized sensitive filename markers are redacted; suspiciously named entries are not opened or traversed.
- Symbolic links and reparse points are excluded, not followed.

## Scope and limitations

This is a heuristic **working-tree preflight**, not a guarantee of safe publication, secret detection completeness or regulatory compliance. It does not inspect Git history, commit author metadata, tags, reflogs, index, remote repositories, release artifacts inside archives, binary resources, compressed files, or dependency-cache directories. It scans selected supported text/config/source formats using UTF-8/UTF-16 BOM decoding. Some secrets can be obfuscated, split over multiple lines, stored under uncommon names, embedded in binaries, or present only in history; false negatives and false positives are possible. A zero-finding report does not mean safe to publish. Verify what will actually be committed, review Git history and previous releases separately, and inspect metadata in other artifacts as appropriate.

Default bounds: 50,000 entries, 64 directory levels, 1 MiB per file, 64 MiB total text read and 10,000 retained findings. Counts include clipped findings; cancellation/limits/unsupported/unreadable entries are reported. This is a local read-only scan of a trusted stable directory tree, not a sandbox for hostile concurrently changing files. Reports avoid absolute root paths and recognized credential/email markers in filenames, but ordinary relative names can still contain identifying information. Review reports before sharing.

If a review points to a real credential, do not publish it. Remove it using your own repository workflow and rotate the credential if it has already been exposed. RepoCleanroom does not edit/delete files, rotate credentials, publish repositories, run Git, or contact any service.

## Tests

```sh
python -m unittest discover -s tests -v
```

23 synthetic tests passed on Linux using generated dummy credential markers, metadata-only exclusions, relative path/category-only redaction, history/link exclusions, email/path checks, UTF decoding, bounds, cancellation and actual CLI JSON/exit codes. No actual user tokens or private repositories are bundled or scanned by the fixtures. Real Windows/Tk GUI execution has not yet been validated.

MIT license.

Generic secret-like assignment markers in filename components (for example password=…) cause the name and contents to be excluded without opening. Unrecognized identifying names may remain.
