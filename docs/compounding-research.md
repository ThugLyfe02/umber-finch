# v0.3: longitudinal research infrastructure

## Why this milestone matters

The system now persists research evidence across releases rather than
discarding it after each scan. It records a normalized snapshot, computes a
content digest, appends a hash-linked record transactionally, and uses the
verified sequence to build release comparisons and a research gap queue.

The corpus must not contain raw user identifiers, proprietary binaries, OS
query values, packet captures, raw logs, paths, or host activity. Only explicitly
provided authorized artifact audit envelopes and redacted observation JSONL
are accepted. The database records a limited aggregate projection, not their
underlying source data. Build labels are operator-provided and unverified.
No acquisition agent, remote activation, collector, app instrumentation,
interception, or data transmission is implemented.

## Evidence lifecycle

```text
authorized local scan / redacted observation input
                  |
       bounded allowlisted projection
                  |
         normalized record digest
                  |
  transactional SQLite append + previous hash
                  |
          verified corpus snapshot
                  |
  release diff / research gap planner / dashboard
                  |
 detached signature over externally held checkpoint
```

The ledger rejects tampering, unexpected schema objects, noncanonical payload,
sequence gaps, duplicate content under another release context, and configured
capacity overflow. An identical re-ingest is idempotent. Writers acquire an
immediate transaction before verifying and appending. Readers use a read-only
transactional snapshot. Capacity is limited to 5,000 records, 1 MiB per record,
and 64 MiB of normalized payloads. Evidence sources are not archived in the
ledger; separately preserve authorized inputs if independent reproduction is
needed.

A locally recomputed chain is not immutable. A privileged user can rewrite the
whole ledger; only comparison against a checkpoint held outside the database
or a verified detached signature can reveal such a rewrite. No central
timestamping, production key, or storage retention policy is assumed.

## Release comparison and research planning

```sh
python -m umber_finch corpus-diff corpus.db --vendor claude --surface desktop --provenance synthetic --before 20.3155.1 --after 20.3155.2
python -m umber_finch research-plan corpus.db --vendor claude --surface desktop --provenance imported_unverified
```

The comparator keeps synthetic and imported evidence separate, and only
compares releases with matching record-kind sets. Acquisition scope equivalence
is not inferred, so missing previously observed features remain
**not reobserved**, never proven removed.

The research plan ranks missing concepts, concepts with only one release of
coverage, and static-only claims. It doubles priority for sensitive taxonomy
groups as an explicit heuristic. This is prioritization, not a calibrated risk
score, evidence of surveillance, or a claim of collection.

Generic profile evidence may be stored under `other`; the corpus does not
identify the actual vendor automatically.

## Signed checkpoints

```sh
python -m umber_finch corpus-attest-message corpus.db > checkpoint.bin
```

Sign those exact domain-separated bytes independently with an existing
Ed25519 key and keep the private key outside the repository and ledger.
The user-controlled public PEM file and its independently verified SHA-256
pin must be supplied:

```sh
python -m umber_finch corpus-attest-verify corpus.db checkpoint.sig public.pem PUBLIC_PEM_SHA256
python -m umber_finch corpus-verify corpus.db --expected-head PINNED_CHECKPOINT_HEAD
```

A signature authenticates the checkpoint to the pinned key, not its underlying
individual claims. It is intentionally invalid after an append; create and
retain a new detached checkpoint signature for each accepted snapshot.
Signature verification requires optional OpenSSL with Ed25519 support.

## Non-executing WebAssembly direct-call graph

`wasm-graph` parses an MVP-oriented instruction subset, function imports,
exports, start function, and direct call indices from an already-supplied
authorized WebAssembly file. It emits candidate reachable imports through a
direct graph, while suppressing raw import names and original code bytes.
Literal category markers are review material only.

The parser has function, instruction, branch-table, nesting, locals, name,
and edge budgets. Unsupported bodies are marked partial. Indirect calls make
reachability partial; no host function is invoked. It does not perform complete
WASM validation, stack typing, instruction execution, dynamic analysis,
decryption or actual data-flow proof. A decoded call site is a static possibility
not a runtime observation.

The observation dependency mode adds same-concept temporal query/report-field
candidate edges. It refuses cross-scope, cross-release, cross-provenance, and
ambiguous many-to-one correlations. These are candidate temporal relationships,
not the original 153-query-to-136-field mapping.

## Externally labeled benchmark gate

The v0.2 synthetic benchmark is retained. v0.3 adds a separate format for
analyst-labeled feature challenges. Only a finite public marker vocabulary is
accepted; no raw files, arbitrary strings, device values, or logs.

1. A benchmark curator creates release-family-grouped labels.
2. Compute the holdout digest and share it separately before a proposer receives
   feedback. The holdout pin commits provenance and canonical holdout cases.
3. Evaluate an independently prepared proposal against that pin.
4. Check training and held-out errors, changed-category support and per-category
   regression. No promotion or active rule modification happens automatically.

```sh
python -m umber_finch benchmark-pin examples/benchmark-challenge.json
python -m umber_finch benchmark-evaluate examples/benchmark-challenge.json examples/benchmark-candidate.json --holdout-sha256 PIN_FROM_PREVIOUS_STEP --minimum-per-class 1 --minimum-families 2
```

The included eight-example challenge is synthetic, not a credible production
benchmark. Default minimum class support is five cases with two distinct
positive and negative families for every changed category, in both splits.
The CLI rejects identical feature vectors, cross-split release families,
contradictory labels, missing holdout support, regressions, and unapproved
feature tokens. It reports Wilson intervals as descriptive per-example
uncertainty; clustered family dependence invalidates an independent-sample
interpretation. Pinning a holdout does not ensure independent labels or
prevent repeated evaluation against public examples. A separate curated,
blinded authorized corpus is still required.

## Local investigation dashboard

The HTML export contains corpus summary counts, filterable release rows,
category totals, and the ledger checkpoint. It is standalone and contains no
third-party assets, API calls or remote dependencies. A restrictive content
security policy permits only the exact embedded script/style hashes.
The dashboard writes only a new explicitly requested file, never overwrites
an existing report. It is an offline export, not a live monitoring service.

## Operational next steps

- Acquire user-authorized historical app samples and independently curated
  labels. Preserve original provenance and legal redistribution limits.
- Establish a review board and holdout custodian; run a truly blind evaluation.
- Store independent signed checkpoints and configure key rotation.
- Validate supported WASM instruction forms against independently reviewed
  public test vectors; add other formats only with a test corpus.
- Add a persistent qualification history after an approved schema/migration
  plan; qualification results are currently standalone signed-input-compatible
  JSON outputs, not written to the research ledger.
