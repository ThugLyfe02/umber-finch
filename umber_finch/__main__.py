"""CLI; no external services, third-party runtime libraries, or app execution."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

from . import __version__
from .evidence import seal, load, compare, sarif
from .scanner import Audit, discover, scan_artifacts, history
from .indicators import version_hint
from .wasm import inspect_file


def positive(value):
    result = int(value)
    if result <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(prog="umber-finch")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="inspect local artifacts and history")
    scan.add_argument("--app", action="append", type=Path, default=[])
    scan.add_argument("--history", action="append", type=Path, default=[])
    scan.add_argument("--discover", action="store_true", help="include conventional install/data roots")
    scan.add_argument("--max-mib", type=positive, default=2048)
    scan.add_argument("--max-files", type=positive, default=20000)
    scan.add_argument("--format", choices=["json", "sarif"], default="json")
    scan.add_argument("--out", type=Path, help="create a new output file; never overwrite")
    verify = sub.add_parser("verify", help="validate report checksum (not authenticity)")
    verify.add_argument("report", type=Path)
    diff = sub.add_parser("diff", help="compare two verified reports")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    wasm = sub.add_parser("wasm", help="inventory a supplied WebAssembly file without executing it")
    wasm.add_argument("sample", type=Path)
    version = sub.add_parser("version", help="exact release observation only")
    version.add_argument("build")
    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            load(args.report)
            result, status = {"valid": True, "authentication": "not_provided"}, 0
        elif args.command == "diff":
            result, status = compare(load(args.before), load(args.after)), 0
        elif args.command == "wasm":
            result, status = inspect_file(args.sample), 0
        elif args.command == "version":
            result, status = {"build": args.build, "hint": version_hint(args.build)}, 0
        else:
            if not (args.app or args.history or args.discover):
                parser.error("select --app, --history, or --discover")
            apps, histories = discover() if args.discover else ([], [])
            audit = Audit(byte_limit=args.max_mib * 1024**2, file_limit=args.max_files)
            for i, app in enumerate(dict.fromkeys(args.app + apps)):
                scan_artifacts(app, f"app-{i}", audit)
            for i, root in enumerate(dict.fromkeys(args.history + histories)):
                history(root, f"history-{i}", audit)
            if not (args.app or args.history or apps or histories):
                audit.gap("discovery", "no_conventional_roots_found")
            report = audit.report()
            result = sarif(report) if args.format == "sarif" else seal(report)
            # Positive evidence takes precedence, but coverage is separately explicit.
            status = (1 if report["presence"] == "known_hash" or report["history_stage"] in {"activated", "report_accepted"}
                      else 3 if report["coverage"] == "partial"
                      else 2 if report["presence"] == "review" or report["history_stage"] != "no_trace"
                      else 0)
        output = json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
        if args.command == "scan" and args.out:
            with args.out.open("x", encoding="utf-8") as stream:
                stream.write(output)
        else:
            print(output, end="")
        return status
    except (ValueError, OSError, KeyError, TypeError, RecursionError):
        print("umber-finch: invalid or inaccessible input/output", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
