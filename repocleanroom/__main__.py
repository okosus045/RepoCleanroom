import argparse
import json
from pathlib import Path
import sys
from . import __version__
from .core import scan, format_report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Review local working-tree text and path markers before publication.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("root", nargs="?", type=Path)
    parser.add_argument("--max-entries", type=int, default=50_000)
    parser.add_argument("--max-file-bytes", type=int, default=1024*1024)
    parser.add_argument("--max-total-bytes", type=int, default=64*1024*1024)
    parser.add_argument("--max-findings", type=int, default=10_000)
    parser.add_argument("--fail-on-findings", action="store_true", help="exit 1 for review signals, 2 for incomplete scan")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--gui", action="store_true")
    args = parser.parse_args(argv)
    if args.gui:
        try:
            from .gui import run
            import tkinter
            try:
                run(args.root)
            except tkinter.TclError as error:
                raise RuntimeError(str(error)) from error
        except (RuntimeError, ImportError) as error:
            parser.exit(2, f"GUI unavailable: {error}\n")
        return 0
    if args.root is None:
        parser.error("select an existing local working tree or --gui")
    try:
        report = scan(args.root, max_entries=args.max_entries, max_file=args.max_file_bytes,
                      max_total=args.max_total_bytes, max_findings=args.max_findings)
    except ValueError as error:
        parser.exit(2, f"Error: {error}\n")
    except OSError:
        parser.exit(2, "Error: could not access the selected working tree.\n")
    print(json.dumps(report.as_dict(), ensure_ascii=True, indent=2) if args.json else format_report(report))
    if args.fail_on_findings:
        if report.truncated or report.cancelled or report.skipped_unreadable or report.skipped_large or report.findings_truncated:
            return 2
        if report.total_findings:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
