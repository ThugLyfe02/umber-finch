# Governed research and evidence exchange (0.5)

The application remains an offline defensive research tool. It never executes
examined programs, collects device data, transmits research, or activates a
candidate detector. All inputs are explicit authorized local files.

## Two-role benchmark protocol

1. Curator runs `challenge-commitment challenge.json > curator.json` and
   `training-export challenge.json > training.json` (all commands below are
   subcommands of `python -m umber_finch`).
2. Curator signs `challenge-message curator.json` with independently controlled
   Ed25519 key. The challenge commits training, holdout, full corpus, provenance
   and detector baseline. Store the signed commitment externally before
   assessment; keep the holdout private.
3. Evaluator receives only training.json and the commitment. Run
   `training-proposal training.json curator.json` to obtain proposal and candidate
   commitment. Save these two objects as separate JSON files. For a refinement
   use `--journal journal.db --parent-event EVENT`; only review-eligible
   qualifications are accepted, and the parent ID is committed.
4. Evaluator signs `candidate-message candidate.json` with a different key and
   stores the signed commitment before the curator releases the holdout.
5. Run `governed-qualify --help` for the positional arguments. The verifier
   checks both signatures, exact pinned public-key file SHA-256, distinct DER
   key identities, challenge and proposal digests, parent binding, current
   baseline and journal holdout consumption. Each decision is journaled with
   commitment digests and signing key pins. Retain signatures and commitments
   outside the journal. Use externally witnessed, time-stamped commitments
   and separated custody if actual blinding must be established.
6. Use `qualification-reproduce journal.db EVENT challenge.json proposal.json`
   to re-execute the exact numerical qualification and compare the committed
   result. A candidate never alters the installed detector. A passing result
   is review eligibility, not production promotion.
7. `paired-family-report challenge.json proposal.json HOLDOUT_SHA256` reports
   improved, regressed and tied families and an exact sign test. This is
   descriptive; family independence, representativeness and multiple-testing
   control require separate study design.

Use externally curated labeled data for real claims; bundled challenge and
tests are synthetic. Distinct keys are not proof of distinct humans or
independent labeling. This protocol cannot prove that anyone kept a holdout
secret, or that a commitment existed at an earlier time. Local journal
uniqueness does not prevent reuse in a separate ledger. The older unsigned
benchmark commands remain usable and are not equivalent to this signed path.

## Static release lineage

`native-lineage BEFORE AFTER` compares two authorized native executable files.
The multiset of region hashes, sizes, flags, kind and architecture enables
exact-region matching without exposing raw region contents. Partial coverage
is preserved; unmatched size totals may count overlapping regions. Identical
static content does not imply identical runtime behavior. Changed content is
not automatically semantic change. No disassembly or similarity heuristic is
used. Use `native-inventory` for full supported structural metadata.

## Reproducibility admission

`assurance-admit REPORT SIG KEY PIN LEDGER MANIFEST JOURNAL CORPUS_HEAD JOURNAL_HEAD`
requires an exact dossier reproduction from the supplied source files,
a detached signature against a pinned key, and independently retained
checkpoint heads. The result contains evidence state counts and checkpoint
identifiers, not a compliance certification. This is a local API/CLI,
not a deployed network service. Authentication, RBAC, TLS, tenant isolation,
key rotation and audit retention would need deployment-specific controls.

## Federated research exchange

`federation-summary LEDGER JOURNAL MANIFEST --minimum-records 3`
exports only coarse, thresholded category bands separated by surface and
provenance. No source file path, build, vendor, device identifiers, timestamps,
raw data, exact count or evidence hash is exported. Sign this exact document
using `federation-message SUMMARY`; compare separately signed sources with
`federation-compare --publisher SUMMARY SIG KEY PIN` repeated for each publisher.
The comparison counts distinct signing keys, not people, corroboration,
or unique underlying records. Suppression is not differential privacy;
repeated releases can leak changes, and sharing requires explicit consent.
No automatic exchange or network endpoint is implemented.

## Research economics and Bayesian assumptions

`research-yield JOURNAL COSTS` joins analyst costs to unique qualification
event IDs, separates provenance, reports unpriced attempts and computes
review eligibility and paired error changes per resource hour. Accounting
does not sum generalization improvement across distinct holdouts.

`beta-plan INPUT` ranks explicitly supplied Bernoulli success/failure
observations using Beta priors and posterior expected successes per cost.
The user is responsible for outcome labels, independence and relevance.
These are not calibrated forensic confidence probabilities.

The new regression tests exercise signature substitution, same-key rejection,
commitment tampering, replay, fresh-holdout refinement, strict reproduction,
summary suppression and deduplication, architecture-separated lineage, and
seeded malformed binary mutation and truncation campaigns.
