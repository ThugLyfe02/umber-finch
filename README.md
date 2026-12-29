# Umber Finch — privacy forensics

An independent, local-first forensic tool for investigating desktop app privacy
and device-check traces on systems you own or have authorization to inspect.
This project is not affiliated with Anthropic or any other AI vendor.

In December 2026, Anthropic acknowledged a limited fraud-prevention experiment
in Claude Desktop, which it subsequently disabled. See the
[vendor statement](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude).
Community researchers documented the bundled module and historical traces.
This tool independently implements **detection**, not the device fingerprinting
or remotely controlled collector itself.

## Quick start

Python 3.10+; no third-party Python runtime dependencies (optional OpenSSL for signed registry verification), network requests, API keys,
administrator access, app launch, decryption, extraction or configuration changes.

```sh
python -m umber_finch scan --discover
python -m umber_finch scan --app /path/to/Claude.app --history /path/to/Claude-data
python -m umber_finch scan --app /path/to/app.asar --out before.audit.json
python -m umber_finch verify before.audit.json
python -m umber_finch diff before.audit.json after.audit.json
python -m umber_finch scan --app /path/to/app.asar --format sarif
python -m umber_finch version 20.3155.2
python -m umber_finch wasm /path/to/already-supplied/program.wasm
```

Run from the repository root. Optionally install with `pip install .` in a
virtual environment to get the `umber-finch` entry point. Prefer explicit
paths when preserving a historic installation or staged update. Discovery is
conservative, not exhaustive. For compressed installers, provide already
extracted resources rather than running an installer.

## Evidence model

| Axis | Meaning |
|---|---|
| Known hash | Bytes match a published SHA-256 sample. Not proof of execution. |
| Review | Named payload candidate or a static wrapper/endpoint string. |
| No match | No covered indicators in inspected artifact sources. |
| Record present | Nonempty local record; reported stage is a build-dependent research hint. |
| Activated | Timestamped worker-start log; record values alone do not establish activation. |
| Report accepted | Legacy v0.1 report state only; v0.2 does not infer acceptance from local records or transport status. |
| Partial | Input missing, unreadable, invalid, unsupported, or a resource budget was hit. |

All history stages are interpretations of local records using published
research. They are not a determination of compromise, current enrollment,
vendor intent, or complete historical behavior. Version hints use exact
reported builds, not monotonic comparisons across release channels.

The original research and later community checkers differ in how they describe some records. v0.2 deliberately downgrades record-only conclusions to `record_present` and preserves the old interpretation as a research hint.

### Exit codes

* 0: no covered evidence in inspected scope
* 1: known hash or timestamped worker activation (or legacy history state) (coverage may also be partial)
* 2: review-level indicators, broad capability candidates or lower-stage historical traces
* 3: incomplete evidence collection with no high-stage positive finding
* 4: CLI I/O or report verification error (argument parsing uses 2)

Always inspect coverage and gaps alongside the exit code.

## Design

* Electron ASAR pickle index parser validates bounds, offsets, sizes, member
  names, duplicate keys, depth, entry limits and unpacked-file handling.
* Streaming SHA-256 with published encrypted and plaintext sample fingerprints;
  no payload download or execution.
* Non-executing WebAssembly v1 inventory: section framing, declared counts,
  per-section hashes and exact sample identity; no host calls or instruction validation.
* Static wrapper references are kept separate from exact payload identification.
* Historical records and timestamped worker events are evaluated separately.
  Raw record values, account identifiers, log snippets and local paths are
  omitted. Reports still contain potentially sensitive dates and findings;
  review them before sharing.
* Bounded reads and directory traversal; symlinks are not intentionally followed
  during traversal. A concurrently hostile filesystem is not a trusted evidence
  acquisition environment; use a read-only snapshot when possible.
* Canonical JSON SHA-256 envelope detects accidental modification. It is not a
  signature or authenticated chain of custody. Diff compares semantic finding
  sets, not machine identity or scope equivalence.
* SARIF output for analyst ingestion, with no automatic upload.

## Verification

```sh
python -m compileall -q umber_finch tests
python -m unittest discover -s tests -v
```

Fixtures are synthetic and do not contain vendor binaries or real user data.
The CI workflow targets Linux, Windows and macOS. See
[architecture](docs/architecture.md) and [source review](docs/reference-review.md).

## Limitations and next milestones

* No live process interception, network capture, telemetry suppression,
  attestation bypass, native collector, or remote agent.
* No definitive proof of absence from incomplete/rotated logs; compressed logs,
  Microsoft Store and Nix-specific installation discovery are not yet supported.
* Generic endpoint strings can survive removal or appear in unrelated code.
* Cross-platform matrix does not replace validating real installations and
  real ASAR archives across release channels.
* v0.2 adds signed indicator manifests, redacted metadata imports, policy drift,
  synthetic qualification, and aggregate reports. Real-sample benchmark,
  independent key governance, authenticated acquisition and independently
  labeled holdout data remain outstanding.

## v0.2 — privacy assurance layer

Based on the public [WildVariable post](https://x.com/wildvariable01/status/2137028909870858703)
and [technical research](https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/docs/device-check-umber-finch-conclusions.md).
See [v0.2 research and operational guide](docs/privacy-assurance.md).

```sh
python -m umber_finch catalog
python -m umber_finch scan --app /path/to/app.asar --capabilities
python -m umber_finch scan --discover --profile all --capabilities
python -m umber_finch replay > synthetic.jsonl
python -m umber_finch observe synthetic.jsonl --mode graph
python -m umber_finch observe synthetic.jsonl --mode correlate
python -m umber_finch observe synthetic.jsonl --mode policy --policy examples/policy.json
python -m umber_finch drift before.jsonl after.jsonl
python -m umber_finch qualify
python -m umber_finch propose
python -m umber_finch fleet before.audit.json after.audit.json
```

The replay is fictional and never reads system identifiers, launches an app or
contacts a server. It demonstrates the reported counts, not the original
field mapping, actual data, or real-world surveillance performance. Generic
markers are literal capability candidates, not indicators of Umber Finch
presence. No remote instruction execution, hidden device checks, native APIs
for collection, user activity monitoring, credential acquisition, packet
interception or payload transmission is implemented.

## v0.3 — longitudinal research and controlled evidence compounding

A local SQLite research ledger now accepts only normalized records, separates
synthetic and imported evidence, verifies a hash-linked sequence, and supports
externally pinned or signed checkpoints. The system adds release comparisons,
a deterministic research gap planner, an offline investigation dashboard,
direct-call WASM graphs, and externally labeled benchmark qualification.

```sh
python -m umber_finch corpus-init corpus.db
python -m umber_finch replay > synthetic.jsonl
python -m umber_finch corpus-ingest corpus.db synthetic.jsonl --kind observation --vendor claude --build 20.3155.1 --surface desktop
python -m umber_finch corpus-verify corpus.db
python -m umber_finch corpus-summary corpus.db
python -m umber_finch research-plan corpus.db --vendor claude --surface desktop --provenance synthetic
python -m umber_finch dashboard corpus.db investigation.html
python -m umber_finch observe synthetic.jsonl --mode dependencies
python -m umber_finch wasm-graph /path/to/authorized/program.wasm
python -m umber_finch benchmark-pin examples/benchmark-challenge.json
```

See [the research corpus and benchmark guide](docs/compounding-research.md)
for signed attestations, release diff, and the independently pinned holdout
workflow. The ledger is not a production data source or authenticated
acquisition system; the repository ships no real host telemetry.

### Research intelligence v0.4

Dependency-aware claims, evidence withdrawal/challenge propagation, persistent
qualification history, native binary inventory, counterfactual sensitivity,
hypothetical information gain, descriptive forecast calibration, cross-vendor
comparison and reproducible signed dossiers are documented in
[the research intelligence guide](docs/research-intelligence.md).

### Governed research v0.5

Two-role signed benchmark commitments, training-only candidate refinement,
paired-family evaluation, qualification replay, structural release lineage,
signed reproducibility admission, privacy-minimized federated summaries and
research resource accounting are described in
[the governed research guide](docs/governed-research.md).

### Intelligence factory v0.6

Temporal claim replay, review aging, scope-separated consensus,
budgeted experiment scheduling, training-only regression repair and execution,
cross-corpus transfer evaluation, a third-role local witness vault,
coarse binary profiles, and tenant-bound signed dossier admission:
[architecture and usage](docs/intelligence-factory.md).
