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
from . import corpus, attestation, benchmark
from .wasm_graph import analyze_file
from .dependencies import dependencies
from .dashboard import write_dashboard
import sqlite3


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
    events.add_argument("--mode", choices=["graph", "correlate", "policy", "dependencies"], default="graph")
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
    wg = sub.add_parser("wasm-graph", help="non-executing direct-call graph")
    wg.add_argument("sample", type=Path)
    ci = sub.add_parser("corpus-init", help="initialize a new local research ledger")
    ci.add_argument("ledger", type=Path)
    ca = sub.add_parser("corpus-ingest", help="append a normalized evidence record")
    ca.add_argument("ledger", type=Path)
    ca.add_argument("input", type=Path)
    ca.add_argument("--kind", choices=["audit", "observation"], required=True)
    ca.add_argument("--vendor", choices=sorted(corpus.VENDORS), required=True)
    ca.add_argument("--build", required=True)
    ca.add_argument("--surface", choices=["desktop", "cli"], required=True)
    ca.add_argument("--synthetic-audit", action="store_true")
    cv = sub.add_parser("corpus-verify", help="verify ledger and optional independently held head")
    cv.add_argument("ledger", type=Path)
    cv.add_argument("--expected-head")
    cs = sub.add_parser("corpus-summary", help="summarize longitudinal release evidence")
    cs.add_argument("ledger", type=Path)
    cd = sub.add_parser("corpus-diff", help="compare two release groups")
    cd.add_argument("ledger", type=Path)
    cd.add_argument("--vendor", choices=sorted(corpus.VENDORS), required=True)
    cd.add_argument("--surface", choices=["desktop", "cli"], required=True)
    cd.add_argument("--provenance", choices=sorted(corpus.PROVENANCE), required=True)
    cd.add_argument("--before", required=True)
    cd.add_argument("--after", required=True)
    plan = sub.add_parser("research-plan", help="rank longitudinal research coverage gaps")
    plan.add_argument("ledger", type=Path)
    plan.add_argument("--vendor", choices=sorted(corpus.VENDORS), required=True)
    plan.add_argument("--surface", choices=["desktop", "cli"], required=True)
    plan.add_argument("--provenance", choices=sorted(corpus.PROVENANCE), required=True)
    cmsg = sub.add_parser("corpus-attest-message", help="emit canonical checkpoint signing bytes")
    cmsg.add_argument("ledger", type=Path)
    catt = sub.add_parser("corpus-attest-verify", help="verify a signed checkpoint")
    catt.add_argument("ledger", type=Path)
    catt.add_argument("signature", type=Path)
    catt.add_argument("public_key", type=Path)
    catt.add_argument("key_sha256")
    cp = sub.add_parser("benchmark-pin", help="compute sealed holdout digest")
    cp.add_argument("input", type=Path)
    cb = sub.add_parser("benchmark-evaluate", help="evaluate an externally labeled challenge")
    cb.add_argument("input", type=Path)
    cb.add_argument("proposal", type=Path)
    cb.add_argument("--holdout-sha256", required=True)
    cb.add_argument("--minimum-per-class", type=positive, default=5)
    cb.add_argument("--minimum-families", type=positive, default=2)
    dash = sub.add_parser("dashboard", help="export local self-contained corpus dashboard")
    dash.add_argument("ledger", type=Path)
    dash.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "corpus-init":
            result, status = corpus.initialize(args.ledger), 0
        elif args.command == "corpus-ingest":
            if args.kind == "audit":
                record = corpus.from_audit(args.input, args.vendor, args.build, args.surface, args.synthetic_audit)
            else:
                if args.synthetic_audit:
                    parser.error("--synthetic-audit only applies to audit inputs")
                record = corpus.from_observations(args.input, args.vendor, args.build, args.surface)
            result, status = corpus.append(args.ledger, record), 0
        elif args.command == "corpus-verify":
            result, status = corpus.checkpoint(args.ledger, args.expected_head), 0
        elif args.command == "corpus-summary":
            result, status = corpus.summary(args.ledger), 0
        elif args.command == "corpus-diff":
            result, status = corpus.compare_releases(args.ledger, args.vendor, args.surface, args.provenance, args.before, args.after), 0
        elif args.command == "research-plan":
            result, status = corpus.research_plan(args.ledger, args.vendor, args.surface, args.provenance), 0
        elif args.command == "corpus-attest-message":
            sys.stdout.buffer.write(attestation.message(corpus.checkpoint(args.ledger)))
            return 0
        elif args.command == "corpus-attest-verify":
            result, status = attestation.verify(args.ledger, args.signature, args.public_key, args.key_sha256), 0
        elif args.command == "benchmark-pin":
            result, status = benchmark.holdout_pin(benchmark.read(args.input)), 0
        elif args.command == "benchmark-evaluate":
            proposal = json.loads(bounded(args.proposal, 1024 * 1024), object_pairs_hook=unique)
            result = benchmark.evaluate(benchmark.read(args.input), proposal, args.holdout_sha256, args.minimum_per_class, args.minimum_families)
            status = 2 if result["gate"] == "rejected" else 0
        elif args.command == "dashboard":
            result, status = write_dashboard(args.ledger, args.output), 0
        elif args.command == "wasm-graph":
            result, status = analyze_file(args.sample), 0
        elif args.command == "catalog":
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
            elif args.mode == "dependencies":
                result = dependencies(observed, args.window)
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
    except (ValueError, OSError, KeyError, TypeError, RecursionError, sqlite3.Error):
        print("umber-finch: invalid or inaccessible input/output", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
