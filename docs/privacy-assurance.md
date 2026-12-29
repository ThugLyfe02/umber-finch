# Umber Finch v0.2: research-driven privacy assurance

## Scope and research provenance

The December 27 WildVariable01 post enumerated 128 candidate information items
across nine groups, including a separate CLI surface. The original December 25
technical report documents **153 native queries and 136 output fields** during
a controlled Windows offline run, and explains why its test process and
substituted inputs do not establish the contents submitted by the real app.

Sources:

- https://x.com/wildvariable01/status/2137028909870858703
- https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/docs/device-check-umber-finch-conclusions.md
  (reviewed source blob ddaea6703a375157320d56570604cbf9ea9e95aa)
- https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude
- https://github.com/LayoutXML/Umber-Finch-check

The purpose is independent defensive evidence analysis, not replication of the
underlying collection architecture. The system does not gather host identity,
hardware attributes, activity counts, credentials, account IDs, private
network configuration, contents of files outside authorized artifact scope,
or provider-side reports. It does not use a native query bridge, remotely
activate modules, recover grants, or decrypt or execute a captured module.

## Research concept coverage

| Group | Concepts |
|---|---:|
| Locale | 4 |
| Device identity | 10 |
| Hardware | 18 |
| Network | 15 |
| User activity | 13 |
| Security posture | 18 |
| Virtualization | 10 |
| Application runtime | 21 |
| CLI context | 19 |
| Total | 128 |

The catalog is a taxonomy, not 128 independent working detectors. The optional
static capability layer contains 26 broad literal markers across nine
categories. It may find words in comments, dependencies or dormant code.
That is *review material*, not proof of a native API call.

## Evidence workflow

1. Select authorized application artifacts. Inspect without executing.
2. Produce a bounded static inventory with SHA-256 fingerprints.
3. Independently obtain already-redacted, authorized observation metadata.
   Import only an allowlisted concept/channel and ordinal event/scope labels.
4. Compare temporal associations within the same surface, build, provenance
   and scope. No causal, transport-transaction or payload-content assertion.
5. Evaluate graph and policy drift. An explicit analyst-authored policy is not
   a vendor promise or legal assessment.
6. Store the hash envelope and aggregate counts only as needed. Do not publish
   account-level reports. An aggregate counts duplicate report content, not
   people or unique hosts.

Example JSONL observation (one JSON object per line):

```json
{"schema":"umber-finch.observation/v1","event_id":"event-1","scope":"scope-1","surface":"desktop","build":"20.3155.1","kind":"query_observed","timestamp":"2026-12-25T00:00:00Z","concept":"processor_model","synthetic":true}
```

No query values, URL, request body, raw log, file path, hostname, account ID or
machine identifiers are accepted by this format. Static capability, query
observation, report field observation, transport metadata, and worker
observation are distinct. An imported statement is never automatically
authenticated. Scope aliases must be locally assigned ordinals and are not a
stable device identity.

## Signed registry governance

The built-in catalog contains public research hashes. Optional external
indicator manifests require an independently pinned Ed25519 public key and a
detached signature. The CLI never downloads keys or manifests. The operator
provides a minimum accepted revision to defend against rollback; the scanner
does not silently maintain persistent revision state.

Manifest format:

```json
{"schema":"umber-finch.indicator-manifest/v1","revision":1,"samples":[{"sha256":"0000000000000000000000000000000000000000000000000000000000000000","size":1,"build":"20.3155.1","kind":"encrypted"}]}
```

The all-zero digest is only a format placeholder, not an indicator. Use a
reviewed sample manifest and a privately managed signing key. To obtain
canonical, domain-separated bytes for your existing signing process:

```sh
python -m umber_finch registry-message manifest.json > manifest.bin
```

The external signature must be Ed25519 over those exact bytes. Verification
uses optional OpenSSL, a strict Ed25519 SPKI public key, a SHA-256 pin of the
exact public PEM file bytes, bounded inputs and a locally specified revision
floor. Example verification:

```sh
python -m umber_finch registry-verify manifest.json manifest.sig public.pem PUBLIC_PEM_SHA256 --minimum-revision 1
```

A verified manifest can be used with scan flags `--registry`, `--signature`,
`--public-key`, `--key-sha256`, and `--minimum-revision`. Conflicting built-in
sample definitions are rejected. A valid signature authenticates the
manifest to the pinned key; it does not establish its accuracy or the trust
of the signing organization. No production signing authority is created.

## Regression qualification and controlled improvement

The synthetic lexical benchmark separates training and holdout contexts.
It tracks TP/TN/FP/FN, precision, recall, FPR and category regressions. Candidate
proposals select from an analyst-curated literal vocabulary using training
results only, then must improve holdout performance without per-category
regressions. A candidate is *review eligible*, never automatically applied.
The proposal command does not change files, download new rules or commit code.

The current fixture set is small, synthetic, and public. Therefore its scores
cannot establish real-world detection accuracy or generalization; a real
private, separately labeled authorized evaluation corpus and independent
review are required before production adoption.

## Corrected historical semantics

Earlier community research linked local record names to activation and
acceptance, but the original Windows research also identified persistent
random-value storage under a related record name. Version/platform and local
state matter. Without a build-specific verified schema, nonempty records now
produce only a record-presence finding, including the earlier stage as a
research hint. Even a successful HTTP status or local record cannot reveal
report contents. The v0.1 acceptance state remains readable for old reports.

## Production gaps

- No provider-specific adapters for live telemetry or native process signals.
- No packet capture, interception or traffic modification.
- Discovery profiles are conventional paths, not exhaustive package inventory.
- No independent real-world corpus yet, and there is no production key owner.
- Report checksums are not proof of chain of custody or identity.
- The fleet aggregator counts unique content, not unique enrolled devices.
- Policy drift compares compatible single-build/surface/provenance groups;
  differences in acquisition scope may yield apparent removals.
