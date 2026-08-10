---
name: new-connector
description: Scaffold a new security tool connector following the project's connector protocol, including identity claims, provenance claims, replay mode and fixture tests.
argument-hint: [tool name, e.g. checkov]
---

# New connector: $ARGUMENTS

Read `docs/plans/PHASE-3-source-expansion.md` and an existing connector in
`src/fce/connectors/` first, then follow that shape.

## Requirements

1. Implement the `Connector` protocol: `source_name` and
   `parse(payload, context) -> Iterator[Finding]`.
2. **Emit `IdentityClaim`s** with correct `ClaimStrength`. This is the single
   most important part — without identity claims the resolver cannot place these
   findings on an asset and dedup silently fails. Globally unique identifiers
   (instance ID, ARN, k8s UID, image digest, MAC, repo URL) are STRONG; hostname,
   FQDN and IP are WEAK.
3. **Emit `ProvenanceClaim`s** where derivable — base image digest, AMI, IaC
   module, package manifest path. Phase 5 root-cause grouping depends on these.
4. Set `finding_type` correctly so the right Tier 2 fingerprint branch applies.
5. Map `control_id` through `config/controls_map.yaml`; add any unmapped rule IDs
   to that file rather than leaving them null.
6. Support `--replay <path>` reading committed fixtures, so the project runs with
   no credentials.
7. Retain the original payload in `Finding.raw`.
8. Add a trimmed fixture to `data/fixtures/` and a parser test against it.

## After building

Run `fce ingest --source $ARGUMENTS --replay data/fixtures/`, then `/check-metrics`.
A new source commonly drops precision by introducing weak identity claims —
find the false merges rather than raising thresholds.
