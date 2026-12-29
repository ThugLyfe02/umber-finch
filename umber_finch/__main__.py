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
from . import corpus, attestation, benchmark, research_journal, claims, dossier, uncertainty, governed, lineage, assurance, research_metrics, temporal, orchestration, vault, tenant
from .native_inventory import inspect_file as native_inspect_file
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
    ig = sub.add_parser("information-gain", help="rank hypothetical tests under explicit probability assumptions")
    ig.add_argument("input", type=Path)
    fp = sub.add_parser("forecast-pin", help="pin supplied forecast holdout labels")
    fp.add_argument("input", type=Path)
    fc = sub.add_parser("forecast-score", help="score externally labeled probabilistic forecasts")
    fc.add_argument("input", type=Path)
    fc.add_argument("--holdout-sha256", required=True)
    ni = sub.add_parser("native-inventory", help="read-only PE, ELF and Mach-O structural inventory")
    ni.add_argument("sample", type=Path)
    ji = sub.add_parser("journal-init", help="initialize an independent research journal")
    ji.add_argument("journal", type=Path)
    jh = sub.add_parser("journal-history", help="verify and summarize qualification/review history")
    jh.add_argument("journal", type=Path)
    jh.add_argument("--expected-head")
    jq = sub.add_parser("journal-qualify", help="evaluate and journal a candidate against a fresh holdout")
    jq.add_argument("journal", type=Path)
    jq.add_argument("input", type=Path)
    jq.add_argument("proposal", type=Path)
    jq.add_argument("--holdout-sha256", required=True)
    jq.add_argument("--minimum-per-class", type=positive, default=5)
    jq.add_argument("--minimum-families", type=positive, default=2)
    jq.add_argument("--parent-event")
    jr = sub.add_parser("journal-review", help="record an explicit analyst review decision")
    jr.add_argument("journal", type=Path)
    jr.add_argument("ledger", type=Path)
    jr.add_argument("--kind", choices=["withdraw_record","restore_record","challenge_claim","resolve_claim"], required=True)
    jr.add_argument("--target", required=True)
    jr.add_argument("--basis", required=True)
    jr.add_argument("--reason", choices=sorted(research_journal.REASONS), required=True)
    jr.add_argument("--manifest", type=Path)
    for name,help_text in (("claims","evaluate claim dependency graph"),("counterfactual","evaluate removal sensitivity"),("claim-priority","rank evidence resolution leverage")):
        command=sub.add_parser(name,help=help_text)
        command.add_argument("ledger",type=Path)
        command.add_argument("manifest",type=Path)
        command.add_argument("--journal",type=Path)
        if name=="counterfactual":
            command.add_argument("--exclude",action="append",required=True)
    cvg=sub.add_parser("cross-vendor",help="compare evidence vocabulary across vendor labels")
    cvg.add_argument("ledger",type=Path)
    dos=sub.add_parser("dossier",help="export reproducible assurance dossier")
    dos.add_argument("ledger",type=Path)
    dos.add_argument("manifest",type=Path)
    dos.add_argument("output",type=Path)
    dos.add_argument("--journal",type=Path)
    dm=sub.add_parser("dossier-message",help="emit canonical dossier signing bytes")
    dm.add_argument("report",type=Path)
    dv=sub.add_parser("dossier-verify",help="verify detached dossier signature and optional reproduction")
    dv.add_argument("report",type=Path)
    dv.add_argument("signature",type=Path)
    dv.add_argument("public_key",type=Path)
    dv.add_argument("key_sha256")
    dv.add_argument("--ledger",type=Path)
    dv.add_argument("--journal",type=Path)
    dv.add_argument("--manifest",type=Path)
    for name in ("challenge-commitment", "training-export", "challenge-message", "candidate-message", "beta-plan", "federation-message"):
        command=sub.add_parser(name)
        command.add_argument("input",type=Path)
    tp=sub.add_parser("training-proposal")
    tp.add_argument("training",type=Path)
    tp.add_argument("commitment",type=Path)
    tp.add_argument("--journal",type=Path)
    tp.add_argument("--parent-event")
    qr=sub.add_parser("qualification-reproduce")
    qr.add_argument("journal",type=Path)
    qr.add_argument("event_id")
    qr.add_argument("benchmark",type=Path)
    qr.add_argument("proposal",type=Path)
    pf=sub.add_parser("paired-family-report")
    pf.add_argument("benchmark",type=Path)
    pf.add_argument("proposal",type=Path)
    pf.add_argument("holdout_digest")
    gq=sub.add_parser("governed-qualify")
    for name in ("journal","benchmark","proposal","curator_commitment","curator_signature","curator_key"):
        gq.add_argument(name,type=Path)
    gq.add_argument("curator_pin")
    for name in ("evaluator_commitment","evaluator_signature","evaluator_key"):
        gq.add_argument(name,type=Path)
    gq.add_argument("evaluator_pin")
    gq.add_argument("--minimum-per-class",type=positive,default=5)
    gq.add_argument("--minimum-families",type=positive,default=2)
    gq.add_argument("--parent-event")
    lin=sub.add_parser("native-lineage")
    lin.add_argument("before",type=Path)
    lin.add_argument("after",type=Path)
    gw=sub.add_parser("assurance-admit")
    for name in ("report","signature","key"):
        gw.add_argument(name,type=Path)
    gw.add_argument("pin")
    for name in ("ledger","manifest","journal"):
        gw.add_argument(name,type=Path)
    gw.add_argument("corpus_head")
    gw.add_argument("journal_head")
    fed=sub.add_parser("federation-summary")
    for name in ("ledger","journal","manifest"):
        fed.add_argument(name,type=Path)
    fed.add_argument("--minimum-records",type=positive,default=3)
    fcmb=sub.add_parser("federation-compare")
    fcmb.add_argument("--publisher",action="append",nargs=4,required=True,metavar=("SUMMARY","SIGNATURE","KEY","PIN"))
    yacc=sub.add_parser("research-yield")
    yacc.add_argument("journal",type=Path)
    yacc.add_argument("costs",type=Path)
    tl=sub.add_parser("claim-timeline")
    for key in ("ledger","journal","manifest","points"):
        tl.add_argument(key,type=Path)
    tl.add_argument("--stale-after",type=positive,default=20)
    co=sub.add_parser("scope-consensus")
    for key in ("ledger","journal","manifest"):
        co.add_argument(key,type=Path)
    for name in ("experiment-schedule","witness-message","tenant-grant-message"):
        command=sub.add_parser(name)
        command.add_argument("input",type=Path)
    rc=sub.add_parser("training-campaign")
    rc.add_argument("portfolio",type=Path)
    rc.add_argument("jobs",type=Path)
    rr=sub.add_parser("regression-repair")
    for key in ("training","commitment","proposal"):
        rr.add_argument(key,type=Path)
    rr.add_argument("--max-trials",type=positive,default=32)
    rr.add_argument("--parent-event")
    tf=sub.add_parser("transfer-evaluate")
    for key in ("source","target","proposal"):
        tf.add_argument(key,type=Path)
    tf.add_argument("source_pin")
    tf.add_argument("target_pin")
    sp=sub.add_parser("structural-profile")
    sp.add_argument("before",type=Path)
    sp.add_argument("after",type=Path)
    vi=sub.add_parser("vault-init")
    vi.add_argument("vault",type=Path)
    vr=sub.add_parser("witness-receipt")
    vr.add_argument("challenge",type=Path)
    vr.add_argument("candidate",type=Path)
    for key in ("curator_pin","evaluator_pin","witness_pin"):
        vr.add_argument(key)
    vq=sub.add_parser("witnessed-qualify")
    for key in ("vault","journal","benchmark","proposal","challenge","candidate","receipt",
                "curator_signature","curator_key","evaluator_signature","evaluator_key","witness_signature","witness_key"):
        vq.add_argument(key,type=Path)
    vq.add_argument("--minimum-per-class",type=positive,default=5)
    vq.add_argument("--minimum-families",type=positive,default=2)
    vq.add_argument("--parent-event")
    ta=sub.add_parser("tenant-admit")
    ta.add_argument("tenant")
    for key in ("grant","grant_signature","authority_key"):
        ta.add_argument(key,type=Path)
    ta.add_argument("authority_pin")
    for key in ("report","report_signature","report_key"):
        ta.add_argument(key,type=Path)
    ta.add_argument("report_pin")
    for key in ("ledger","manifest","journal"):
        ta.add_argument(key,type=Path)
    args = parser.parse_args(argv)
    try:
        def read_json(path):
            return json.loads(bounded(path,8*1024*1024),object_pairs_hook=unique)
        if args.command=="claim-timeline":
            result,status=temporal.timeline(args.ledger,args.journal,read_json(args.manifest),read_json(args.points),args.stale_after),0
        elif args.command=="scope-consensus":
            result,status=temporal.consensus(args.ledger,args.journal,read_json(args.manifest)),0
        elif args.command=="experiment-schedule":
            result,status=orchestration.schedule(read_json(args.input)),0
        elif args.command=="training-campaign":
            result,status=orchestration.run_campaign(read_json(args.portfolio),read_json(args.jobs)),0
        elif args.command=="regression-repair":
            result,status=orchestration.repair(benchmark.read(args.training),read_json(args.commitment),read_json(args.proposal),args.max_trials,args.parent_event),0
        elif args.command=="transfer-evaluate":
            result,status=orchestration.transfer(benchmark.read(args.source),benchmark.read(args.target),read_json(args.proposal),args.source_pin,args.target_pin),0
        elif args.command=="structural-profile":
            result,status=lineage.structural_profile(args.before,args.after),0
        elif args.command=="vault-init":
            result,status=vault.initialize(args.vault),0
        elif args.command=="witness-receipt":
            result,status=vault.receipt(read_json(args.challenge),read_json(args.candidate),args.curator_pin,args.evaluator_pin,args.witness_pin),0
        elif args.command in {"witness-message","tenant-grant-message"}:
            sys.stdout.buffer.write((vault.message if args.command=="witness-message" else tenant.grant_message)(read_json(args.input)))
            return 0
        elif args.command=="witnessed-qualify":
            result=vault.qualify(args.vault,args.journal,benchmark.read(args.benchmark),read_json(args.proposal),read_json(args.challenge),read_json(args.candidate),read_json(args.receipt),
                args.curator_signature,args.curator_key,args.evaluator_signature,args.evaluator_key,args.witness_signature,args.witness_key,args.minimum_per_class,args.minimum_families,args.parent_event)
            status=2 if result["qualification"]["qualification"]["gate"]=="rejected" else 0
        elif args.command=="tenant-admit":
            result,status=tenant.admit(args.tenant,read_json(args.grant),args.grant_signature,args.authority_key,args.authority_pin,args.report,args.report_signature,args.report_key,args.report_pin,args.ledger,read_json(args.manifest),args.journal),0
        elif args.command in {"challenge-commitment","training-export"}:
            result=(governed.challenge if args.command=="challenge-commitment" else governed.training_export)(benchmark.read(args.input))
            status=0
        elif args.command in {"challenge-message","candidate-message","federation-message"}:
            signer={"challenge-message":governed.challenge_message,"candidate-message":governed.candidate_message,"federation-message":assurance.summary_message}[args.command]
            sys.stdout.buffer.write(signer(read_json(args.input)))
            return 0
        elif args.command=="training-proposal":
            result,status=governed.training_proposal(benchmark.read(args.training),read_json(args.commitment),args.journal,args.parent_event),0
        elif args.command=="qualification-reproduce":
            result,status=governed.reproduce(args.journal,args.event_id,benchmark.read(args.benchmark),read_json(args.proposal)),0
        elif args.command=="paired-family-report":
            result,status=governed.paired_family_report(benchmark.read(args.benchmark),read_json(args.proposal),args.holdout_digest),0
        elif args.command=="governed-qualify":
            result=governed.qualify(args.journal,benchmark.read(args.benchmark),read_json(args.proposal),
                read_json(args.curator_commitment),args.curator_signature,args.curator_key,args.curator_pin,
                read_json(args.evaluator_commitment),args.evaluator_signature,args.evaluator_key,args.evaluator_pin,
                args.minimum_per_class,args.minimum_families,args.parent_event)
            status=2 if result["qualification"]["gate"]=="rejected" else 0
        elif args.command=="native-lineage":
            result,status=lineage.compare(args.before,args.after),0
        elif args.command=="assurance-admit":
            result,status=assurance.gateway(args.report,args.signature,args.key,args.pin,args.ledger,
                read_json(args.manifest),args.journal,args.corpus_head,args.journal_head),0
        elif args.command=="federation-summary":
            result,status=assurance.summarize(args.ledger,args.journal,read_json(args.manifest),args.minimum_records),0
        elif args.command=="federation-compare":
            result,status=assurance.combine([(read_json(doc),sig,key,pin) for doc,sig,key,pin in args.publisher]),0
        elif args.command=="research-yield":
            result,status=research_metrics.accounting(args.journal,read_json(args.costs)),0
        elif args.command=="beta-plan":
            result,status=research_metrics.posterior_plan(read_json(args.input)),0
        elif args.command in {"information-gain", "forecast-pin", "forecast-score"}:
            document = json.loads(bounded(args.input, 8 * 1024 * 1024), object_pairs_hook=unique)
            result = uncertainty.plan(document) if args.command == "information-gain" else uncertainty.calibration(document, getattr(args, "holdout_sha256", None))
            status = 0
        elif args.command == "native-inventory":
            result,status=native_inspect_file(args.sample),0
        elif args.command == "journal-init":
            result,status=research_journal.initialize(args.journal),0
        elif args.command == "journal-history":
            result=research_journal.history(args.journal)
            if args.expected_head and result["checkpoint"]["head"]!=args.expected_head:
                raise ValueError("journal head differs from pin")
            status=0
        elif args.command == "journal-qualify":
            proposal=json.loads(bounded(args.proposal,1024*1024),object_pairs_hook=unique)
            result=research_journal.qualify(args.journal,benchmark.read(args.input),proposal,args.holdout_sha256,args.minimum_per_class,args.minimum_families,args.parent_event)
            status=2 if result["qualification"]["gate"]=="rejected" else 0
        elif args.command == "journal-review":
            if args.kind in ("challenge_claim","resolve_claim"):
                if not args.manifest:
                    parser.error("claim review requires --manifest")
                manifest=json.loads(bounded(args.manifest,1024*1024),object_pairs_hook=unique)
                assessed=claims.evaluate(args.ledger,manifest,args.journal)
                matching=[c for c in assessed["claims"] if c["id"]==args.target]
                rows,checkpoint=corpus.records(args.ledger)
                basis=dict(rows).get(args.basis)
                if checkpoint!=assessed["corpus_checkpoint"] or not matching or basis is None or claims.context(basis)!=claims.context(matching[0]):
                    raise ValueError("claim review target or basis mismatch")
            result,status=research_journal.review(args.journal,args.ledger,args.kind,args.target,args.basis,args.reason),0
        elif args.command in ("claims","counterfactual","claim-priority","dossier"):
            manifest=json.loads(bounded(args.manifest,1024*1024),object_pairs_hook=unique)
            if args.command=="claims":
                result=claims.evaluate(args.ledger,manifest,args.journal)
            elif args.command=="counterfactual":
                result=claims.counterfactual(args.ledger,manifest,args.journal,args.exclude)
            elif args.command=="claim-priority":
                result=claims.research_priority(args.ledger,manifest,args.journal)
            else:
                result=dossier.write(args.ledger,manifest,args.journal,args.output)
            status=0
        elif args.command == "cross-vendor":
            result,status=claims.cross_vendor(args.ledger),0
        elif args.command == "dossier-message":
            sys.stdout.buffer.write(dossier.message(args.report))
            return 0
        elif args.command == "dossier-verify":
            manifest=json.loads(bounded(args.manifest,1024*1024),object_pairs_hook=unique) if args.manifest else None
            result,status=dossier.verify(args.report,args.signature,args.public_key,args.key_sha256,args.ledger,args.journal,manifest),0
        elif args.command == "corpus-init":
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
