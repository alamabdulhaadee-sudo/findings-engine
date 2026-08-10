# PHASE 0 — Foundation & Schema

**Effort:** ~1 week (10–15 hrs) · **Gate:** two real sources ingesting into DuckDB

---

## Objective

Stand up the repo, lock the canonical `Finding` schema in code, and prove it by
ingesting real output from two scanners that overlap heavily. No dedup logic yet —
the goal is that the schema survives contact with real data.

## Why two SCA scanners first

Trivy and Grype scanning the same container image produce genuinely overlapping
findings with different field names, package naming conventions, severity
vocabularies, and version formats. That is the real normalization problem in its
smallest form, available in five minutes with no accounts.

---

## Deliverables

1. `pyproject.toml` + working `uv` environment
2. `src/fce/models/` — Pydantic v2 models exactly as specified in MASTER-CONTEXT §5
3. `src/fce/normalize/` — severity mapping, package canonicalization, path
   normalization, CVE/CWE extraction
4. `src/fce/connectors/trivy.py` and `grype.py`
5. `src/fce/store/duckdb_store.py` — persistence layer
6. `src/fce/cli.py` — `fce ingest`, `fce stats`
7. `tests/` — parser tests against committed fixtures
8. `data/fixtures/` — small trimmed real scanner outputs, committed

---

## Step-by-step

### 0.1 — Environment and skeleton (1 hr)

```bash
mkdir findings-engine && cd findings-engine
uv init && uv venv && source .venv/bin/activate
uv add pydantic duckdb polars typer rich pandera httpx
uv add --dev pytest hypothesis ruff mypy
mkdir -p src/fce/{models,connectors,normalize,store} tests data/{raw,fixtures} targets
```

Configure ruff + mypy strict in `pyproject.toml`. Do this now, not later.

### 0.2 — Generate real data BEFORE writing any code (30 min)

```bash
mkdir -p data/raw/{trivy,grype}
for img in python:3.8-slim node:14 ubuntu:18.04; do
  safe=$(echo $img | tr ':/' '__')
  trivy image --format json -o data/raw/trivy/${safe}.json $img
  grype $img -o json > data/raw/grype/${safe}.json
done
```

**Then do the manual diff exercise.** Open one Trivy file and one Grype file side
by side. Find five CVEs present in both. Write down, in a scratch file, exactly
how they differ:

- Field path to the CVE ID
- Field path to package name — and whether the names match exactly
- Version string format
- Severity vocabulary and whether they agree
- What identifies the *asset* in each (image name? digest? neither?)

This 30-minute exercise is the single highest-value activity in Phase 0. It is
your normalization spec, discovered empirically rather than guessed.

### 0.3 — Models (2 hrs)

Implement MASTER-CONTEXT §5 verbatim. Two design points that matter:

- `finding_id` is `uuid5(NAMESPACE_URL, f"{source}:{source_native_id}")` — stable
  across re-runs so re-ingesting the same scan is idempotent.
- `raw: dict` is **always** retained. When dedup misbehaves in Phase 4 you will
  need the original payload to diagnose it.

Write a Hypothesis property test now: round-tripping a `Finding` through
`model_dump_json()` → `model_validate_json()` is lossless.

### 0.4 — Normalization utilities (3 hrs)

This is the real work of Phase 0. Four modules:

**`normalize/severity.py`** — map to 0–100 int.
Priority order: CVSS base score × 10 if present → native label map → default 50.
Keep the native string in `severity_native`; never discard it. Scanners disagree
on severity and that disagreement is signal you will use in Phase 6.

```
CRITICAL 90 | HIGH 75 | MEDIUM 50 | LOW 25 | NEGLIGIBLE/INFO 10 | UNKNOWN 50
```

**`normalize/packages.py`** — the highest-leverage function in the phase.

```python
def canonicalize_package(name: str, ecosystem: str | None) -> tuple[str, str]:
    """Return (canonical_name, ecosystem). Must make Trivy and Grype agree."""
```

Handle at minimum: case folding; PyPI `_`↔`-` equivalence (PEP 503 normalization);
npm scoped packages `@scope/pkg`; Debian source-vs-binary package divergence
(`libssl1.1` vs `openssl`); Maven `groupId:artifactId`; Go module paths. Build a
small override table in `config/package_aliases.yaml` for cases you can only fix
by hand — and expect to add to it.

**`normalize/paths.py`** — repo-relative, forward slashes, no leading `./`,
strip build-dir prefixes. Needed for SAST dedup later.

**`normalize/identifiers.py`** — extract and normalize CVE/GHSA/CWE IDs. Note
that GHSA and CVE IDs alias each other; keep both, mark the CVE as primary when
present. Regex for CVE: `CVE-\d{4}-\d{4,7}`.

### 0.5 — Connectors (3 hrs)

Both connectors implement one protocol:

```python
class Connector(Protocol):
    source_name: str
    def parse(self, payload: dict, context: IngestContext) -> Iterator[Finding]: ...
```

`IngestContext` carries what the scanner output does not: the scanned target,
scan timestamp, and any asset hints from the invocation.

**Critical for Phase 1:** every connector must emit `identity_claims`. Trivy and
Grype scanning `python:3.8-slim` should both emit
`IdentityClaim(kind=CONTAINER_IMAGE_DIGEST, value=<sha256>, strength=STRONG)`.
If the digest isn't in the output, resolve it with
`docker inspect --format='{{index .RepoDigests 0}}'` and pass it in the context.
Without this, Phase 1 has nothing to work with.

Also emit `ProvenanceClaim(kind=BASE_IMAGE_DIGEST, ...)` where derivable — Phase 5
depends on it.

### 0.6 — DuckDB store (2 hrs)

Tables: `findings`, `assets`, `issues`, `remediation_actions`, `merge_decisions`,
`intel_epss`, `intel_kev`.

Store `identity_claims` / `provenance_claims` / `raw` as JSON columns. DuckDB's
`json_extract` is fast enough and this avoids premature schema rigidity. Upsert
on `finding_id` so re-ingestion is idempotent.

Add pandera schema validation at the ingest boundary. Rejected rows go to a
`quarantine` table with the violation reason — never dropped silently.

### 0.7 — CLI and stats (1 hr)

```bash
fce ingest --source trivy --path data/raw/trivy/
fce ingest --source grype --path data/raw/grype/
fce stats
```

`fce stats` prints a Rich table: findings per source, per type, per severity
bucket, distinct CVEs, distinct packages, distinct identity claims by kind, and
quarantined row count.

---

## Acceptance criteria

- [ ] `fce ingest` loads both scanners' real output without errors
- [ ] `fce stats` shows a meaningful count from each source
- [ ] Re-running ingest on the same files produces zero new rows (idempotent)
- [ ] `canonicalize_package` makes Trivy and Grype agree on ≥90% of shared
      packages — **measure this, don't assume it**
- [ ] Every finding carries at least one `IdentityClaim`
- [ ] `pytest` passes; `ruff` and `mypy` clean
- [ ] A `SELECT` over the findings table can find the same CVE from both sources

## Instrumentation to add now

Print this at the end of every ingest — it becomes your Phase 1 baseline:

```
Ingested 4,127 findings from 2 sources
  Distinct CVEs: 891
  CVEs seen by both sources: 612      <-- your dedup opportunity
  Packages where names disagree: 47   <-- your normalization debt
```

---

## Traps

- **Don't build a plugin registry.** Two connectors need a dict, not a framework.
- **Don't skip `raw`.** You will need it.
- **Don't normalize severity into a single canonical label.** Keep the numeric
  score and the native string; disagreement is signal.
- **Don't invent your own schema field names** where OCSF has one. Check the
  OCSF Finding classes and borrow their vocabulary — free credibility.
- **Don't start dedup.** The temptation is enormous once you see 612 overlapping
  CVEs. Resist; Phase 1 does it properly with asset resolution underneath.

---

## Kickoff prompt for the Phase 0 chat

> I'm starting Phase 0 of the project described above. I have Python 3.12, uv,
> Docker, Trivy and Grype installed. I've run scans on python:3.8-slim, node:14,
> and ubuntu:18.04 with both scanners.
>
> Build me, in this order:
> 1. `src/fce/models/` — the full Pydantic v2 model set from MASTER-CONTEXT §5
> 2. `src/fce/normalize/packages.py` — `canonicalize_package()` handling PyPI,
>    npm, deb, rpm, maven, go, with a YAML alias override table
> 3. `src/fce/normalize/severity.py` and `identifiers.py`
> 4. `src/fce/connectors/trivy.py` and `grype.py` — both emitting identity and
>    provenance claims
> 5. `src/fce/store/duckdb_store.py` with idempotent upsert and a quarantine table
> 6. `src/fce/cli.py` with `ingest` and `stats`
> 7. pytest tests including a Hypothesis round-trip property test
>
> Show me the models and the package canonicalization first so I can review the
> design before you write the connectors.
