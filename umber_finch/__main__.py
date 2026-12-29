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
from .taxonomy import catalog
from .observations import read_events, correlate, graph
from .policy import assess, drift
from .fleet import aggregate
from .qualification import qualify, propose
from .replay import synthetic_events
from .registry import verify_manifest, bounded, message, unique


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
    scan.add_argument("--capabilities", action="store_true", help="include broad static privacy capability candidates")
    scan.add_argument("--registry", type=Path)
    scan.add_argument("--signature", type=Path)
    scan.add_argument("--public-key", type=Path)
    scan.add_argument("--key-sha256")
    scan.add_argument("--minimum-revision", type=positive, default=1)
    scan.add_argument("--profile", choices=["claude", "codex", "all"], default="claude", help="conventional app discovery profile")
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
    sub.add_parser("catalog", help="show the research-derived privacy concept catalog")
    sub.add_parser("replay", help="generate synthetic research-shaped events as JSONL")
    events = sub.add_parser("observe", help="analyze existing redacted JSONL observations")
    events.add_argument("input", type=Path)
    events.add_argument("--mode", choices=["graph", "correlate", "policy"], default="graph")
    events.add_argument("--policy", type=Path)
    events.add_argument("--window", type=positive, default=60)
    change = sub.add_parser("drift", help="compare privacy concepts from two redacted observations")
    change.add_argument("before", type=Path)
    change.add_argument("after", type=Path)
    fleet = sub.add_parser("fleet", help="aggregate unique verified report contents")
    fleet.add_argument("reports", type=Path, nargs="+")
    bench = sub.add_parser("qualify", help="evaluate a static-rule proposal on synthetic fixtures")
    bench.add_argument("--candidate", type=Path)
    sub.add_parser("propose", help="generate and qualify a candidate without mutating active rules")
    registry = sub.add_parser("registry-verify", help="verify an offline operator-pinned Ed25519 manifest")
    registry.add_argument("manifest", type=Path)
    registry.add_argument("signature", type=Path)
    registry.add_argument("public_key", type=Path)
    registry.add_argument("key_sha256")
    registry.add_argument("--minimum-revision", type=positive, default=1)
    signing = sub.add_parser("registry-message", help="write canonical signing bytes to stdout (redirect to file)")
    signing.add_argument("manifest", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "catalog":
            result, status = catalog(), 0
        elif args.command == "replay":
            for event in synthetic_events():
                print(json.dumps(event, separators=(",", ":")))
            return 0
        elif args.command == "observe":
            observed = read_events(args.input)
            if args.mode == "policy":
                if not args.policy:
                    parser.error("--policy is required for policy mode")
                result = assess(observed, json.loads(bounded(args.policy, 1024 * 1024), object_pairs_hook=unique))
            elif args.mode == "correlate":
                result = correlate(observed, args.window)
            else:
                result = graph(observed)
            status = 0
        elif args.command == "drift":
            result, status = drift(read_events(args.before), read_events(args.after)), 0
        elif args.command == "fleet":
            result, status = aggregate(args.reports), 0
        elif args.command == "qualify":
            candidate = json.loads(bounded(args.candidate, 1024 * 1024), object_pairs_hook=unique) if args.candidate else None
            result = qualify(candidate)
            status = 2 if result["gate"] == "rejected" else 0
        elif args.command == "propose":
            result = propose()
            status = 2 if result["qualification"]["gate"] == "rejected" else 0
        elif args.command == "registry-message":
            sys.stdout.buffer.write(message(json.loads(bounded(args.manifest, 1024 * 1024), object_pairs_hook=unique)))
            return 0
        elif args.command == "registry-verify":
            _, result = verify_manifest(args.manifest, args.signature, args.public_key, args.key_sha256, args.minimum_revision)
            status = 0
        elif args.command == "verify":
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
            apps, histories = discover(args.profile) if args.discover else ([], [])
            audit = Audit(byte_limit=args.max_mib * 1024**2, file_limit=args.max_files, capabilities=args.capabilities)
            registry_inputs = (args.registry, args.signature, args.public_key, args.key_sha256)
            if any(registry_inputs):
                if not all(registry_inputs):
                    parser.error("all four registry inputs are required")
                samples, audit.registry = verify_manifest(*registry_inputs, args.minimum_revision)
                for digest, sample in samples.items():
                    if digest in audit.hashes and audit.hashes[digest] != sample:
                        raise ValueError("registry conflicts with built-in sample")
                    audit.hashes[digest] = sample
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
                      else 2 if report["presence"] == "review" or report["history_stage"] != "no_trace" or any(f["kind"] == "capability_candidate" for f in report["findings"])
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
