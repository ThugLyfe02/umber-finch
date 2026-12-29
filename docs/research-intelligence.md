# Evidence intelligence (0.4)

This is an offline defensive assurance workflow. No application is executed and
no telemetry is collected or transmitted by these additions.

## Reproduce with synthetic inputs

```sh
python -m umber_finch corpus-init corpus.db
python -m umber_finch replay > synthetic.jsonl
python -m umber_finch corpus-ingest corpus.db synthetic.jsonl --kind observation --vendor claude --build 20.3155.1 --surface desktop
python -m umber_finch journal-init journal.db
python -m umber_finch claims corpus.db examples/claims.json --journal journal.db
python -m umber_finch claim-priority corpus.db examples/claims.json --journal journal.db
python -m umber_finch information-gain examples/information-gain.json
python -m umber_finch journal-history journal.db
python -m umber_finch native-inventory /path/to/authorized/binary
```

Atomic evidence predicates have exact vendor/build/surface/provenance scope.
Derived claims combine atomic predicates through an acyclic all/any graph.
Semantic hashes commit to dependency identities. Withdrawal invalidates support
without rewriting the source corpus; an explicit challenge blocks dependent
claims. A review records a basis digest anchored to the corpus; it is an analyst
decision, not machine proof of contradiction. Missing evidence is never evidence
of absence. Separate normalized records are not necessarily independent sources.

The journal records qualifications using previously pinned external holdout
digests. Repeating the same qualification is idempotent; repurposing a holdout
within this journal is rejected. This is not a globally enforced blind challenge
service. The parent link records lineage, does not activate any detector, and
does not imply improvement on different holdouts. Maintain challenge files,
proposal files and pinned journal/corpus heads independently. SQLite hashing is
tamper-evident with independently retained heads, not tamper-proof.

The native structural parser supports conventional PE32/PE32+, ELF32/ELF64
and thin/universal Mach-O. It reports bounds-checked region metadata, hashes
and approved marker categories. It neither disassembles code nor proves
runtime collection. Unsupported formats and malformed inputs fail closed.

The research priority graph is a structural leverage heuristic. The separate
information-gain planner computes expected binary entropy reduction per cost
from explicitly supplied assumptions; those assumptions are not empirical
estimates. Forecast pin/score provide Brier score, clipped log loss and
ten-bin descriptive calibration error. Development and holdout family IDs
must be disjoint. Label/family truth, external independence and representative
sampling remain the operator's responsibility. Calibration scores are not
production confidence levels.

Use `counterfactual --help`, `journal-review --help`, `journal-qualify --help`,
`cross-vendor --help`, `dossier --help`, and `dossier-verify --help` for exact
arguments. Dossiers commit to evidence and journal snapshots, report content,
and manifest digest. Signing is external using an operator-controlled Ed25519
key; verification requires a pinned public-key digest. Reproduction also
requires the original manifest and snapshots.

The cross-vendor graph links matching normalized categories without merging
vendor scopes. It does not establish equal behavior across products.
