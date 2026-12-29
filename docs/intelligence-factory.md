# Bounded intelligence factory (0.6)

All processing remains offline, explicitly supplied and defensive. Nothing
executes the inspected program, reaches into a live process, collects host
data, contacts an external service or promotes a detector.

## Historical evidence and review prioritization

`claim-timeline LEDGER JOURNAL MANIFEST POINTS --stale-after 20` accepts
an ordered JSON array of prefix pairs, e.g.:

```json
[{"corpus_entries":0,"journal_entries":0},
 {"corpus_entries":10,"journal_entries":2}]
```

Both underlying chains are checked in full. Each historical assessment is
replayed from explicit immutable in-memory prefixes, using the same claim
evaluator as current assessment. Reviews referencing later corpus entries
fail closed. State, support-count and aging transitions include the exact
corpus and journal prefix checkpoints. Sequence age is not wall-clock age
or an empirical probability of evidence decay; unrelated ingests can age a
claim. Historical source provenance must be verified independently.

`scope-consensus LEDGER JOURNAL MANIFEST` retains scope-separated
observations, including challenged, unsupported and invalidated states.
No vendor's observed record is transferred as fact to another vendor and
no arithmetic confidence is fabricated from distinct records.

## Research budget and repair

`experiment-schedule PORTFOLIO` accepts a document of the following shape:

```json
{"schema":"umber-finch.experiment-portfolio/v1","budget":8,"tasks":[
 {"id":"review-a","cost":4,"prior":0.5,"sensitivity":0.9,"specificity":0.9},
 {"id":"review-b","cost":6,"prior":0.5,"sensitivity":0.95,"specificity":0.95}]}
```

A deterministic 0/1 knapsack selects a portfolio under the integer cost
budget, maximizing rounded assumed additive information gain. Correlations
and true costs are not inferred. No scheduler daemon or external actions
are involved.

`regression-repair TRAINING COMMITMENT PROPOSAL --max-trials 32`
searches approved public marker additions/removals and baseline restorations
under a strict trial budget. It checks that every accepted change does not
increase either error count in any observed training family/category.
The result includes training error counts, residual baseline regressions,
candidate commitment and accepted changes. Every proposed candidate still
requires fresh independent holdout qualification; the installed detector is
never modified.

`training-campaign PORTFOLIO JOBS` executes the selected tasks as
bounded training-only repairs. The JOBS JSON array must match every
portfolio task ID; each row contains id, training, commitment, proposal.
One portfolio cost unit is one maximum candidate trial, not measured CPU
time. Selected jobs have per-job input digests. There are no arbitrary
shell commands, external job handlers or holdout access. Output is a
reproducible campaign receipt retained by the operator; it is not a
persistent autonomous worker.

`transfer-evaluate SOURCE TARGET PROPOSAL SOURCE_PIN TARGET_PIN`
checks disjoint submitted family IDs and normalized feature vectors across
the two complete benchmark datasets, then reports separate paired-family
metrics on both pinned holdouts. This descriptive transfer study is not
approval, and distinct labels cannot prove independent sampling.

## Third-role witness vault

Initialize a separate local registry with `vault-init VAULT`. Prepare
curator and evaluator commitments using the v0.5 protocol. Use
`witness-receipt CHALLENGE CANDIDATE CURATOR_PIN EVALUATOR_PIN WITNESS_PIN`
to produce the exact receipt and `witness-message RECEIPT` for its
domain-separated signing bytes. An external witness should retain the
commitments and sign before actual holdout disclosure.

`witnessed-qualify --help` lists all positional inputs. This path validates
three distinct actual Ed25519 keys (not only PEM hashes), all detached
signatures, exact benchmark and candidate binding, and atomically reserves
one candidate receipt per holdout in the separate vault before invoking the
existing journal qualification. Repeating the same receipt is idempotent;
a conflicting receipt is rejected. The vault stores commitments only,
not sample data, raw signatures or private keys. Independently archive
signed receipts and public keys, and maintain trusted custody and
external timestamps. Replacing the local vault or using a separate vault
can bypass local anti-reuse; the legacy unsigned qualification CLI
also remains available. The vault is not an isolated cloud custody system.
An interruption after reservation can be retried with identical inputs.

## Structural release comparison

`structural-profile BEFORE AFTER` compares architecture-scoped region kind,
permission flags, size buckets and normalized category candidates, with
multiset Jaccard similarity. Coverage gaps remain visible. This complements
exact hash lineage but is not disassembly, instruction semantics or
functional equivalence. A coarse profile can match different contents.

## Tenant-bound admission

Use an operator-approved grant object with schema
umber-finch.tenant-grant/v1, tenant, role assurance_verifier, dossier_digest,
corpus_head, journal_head, report_signer_pin and authority_pin. The authority
signs `tenant-grant-message GRANT`. `tenant-admit --help` lists arguments.
The exact tenant, distinct authority/report keys, grant signature, report
signature, source replay and independently retained heads must match.

This local gate authenticates a scoped authorization to a specific dossier.
There is no deployed multi-tenant service, database isolation, user
session, grant expiration, revocation, TLS, or administrative API. The
calling operator controls file access and trusted key pins.
