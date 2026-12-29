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

Python 3.10+; no third-party runtime dependencies, network requests, API keys,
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
| Started | Nonempty local initialization record. |
| Activated | Local activation record or timestamped worker-start log. |
| Report accepted | Local record associated with successful submission in analyzed builds. Not a server-authenticated receipt or proof of what was transmitted. |
| Partial | Input missing, unreadable, invalid, unsupported, or a resource budget was hit. |

All history stages are interpretations of local records using published
research. They are not a determination of compromise, current enrollment,
vendor intent, or complete historical behavior. Version hints use exact
reported builds, not monotonic comparisons across release channels.

### Exit codes

* 0: no covered evidence in inspected scope
* 1: known hash or activation/report acceptance record (coverage may also be partial)
* 2: review-level indicators or lower-stage historical traces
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
* Next: published hash-pinned regression corpus (without redistributing
  proprietary binaries), signed indicator manifests, offline network-metadata
  import, privacy policy drift, fleet-level aggregate reporting by opt-in.
