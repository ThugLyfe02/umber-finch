# Architecture and trust boundaries

```text
Authorized install roots / selected archives     Selected application history
             |                                             |
   bounded read-only filesystem                 named records + log grammar
             |                                             |
      ASAR index / byte stream                 local evidence stage inference
             |                                             |
    SHA-256 + literal markers                              |
             +--------------------+------------------------+
                                  |
                    evidence + coverage + limitations
                                  |
                   canonical JSON envelope / SARIF
                                  |
                    offline verification and diff
```

## Threat model

Inputs are untrusted. The scanner treats archives and logs as data, never code.
It rejects traversal components and invalid offsets; it does not extract
archives, start subprocesses, or follow archive links. Resource budgets are
shared across selected scopes. Files that change while read generate a coverage
gap. The tool is not designed to operate against a privileged adversary
concurrently modifying directory ancestors or the scanner process itself.

The output sink is stdout or an explicitly requested new file. No default
telemetry, automatic upload, raw evidence archive, hidden persistence, or
collection of hardware identifiers, network interfaces, keyboards, account
tokens, chats or documents.

## Interpretation lattice

Artifact presence and execution history are orthogonal axes. A clean current
archive does not erase historic local evidence. An exact encrypted payload
hash is not evidence of account selection. A worker marker suggests activation
but cannot reveal what was transmitted. A local success record is not an
authenticated server acknowledgment. Absence of a trace is never a global
negative guarantee.

## Reproducibility

Record observed sample hashes, lengths, build labels and source links. Test
digest matching with synthetic bytes and a test-only catalog; never represent
these fixtures as real payloads. Pin CI actions to commit IDs and keep runner
permissions read-only. Release binaries should require a separate reproducible
build and signing pipeline.
