# MASTER CONTEXT — Findings Correlation Engine

> **Paste this entire file at the top of every new phase chat.** It gives a fresh
> session everything it needs without re-deriving the project. Then paste the
> relevant `PHASE-N` brief underneath it.

---

## 1. What this project is

An original implementation of a well-documented security-industry concept: a
**multi-source security findings correlation and prioritization engine**.

Given N findings from M heterogeneous security tools, produce a deduplicated,
root-cause-grouped, risk-ranked list of **distinct remediation actions**, where
the collapse from findings to actions is defensible and the ranking is explainable.

This is a portfolio project targeting SOC analyst / detection engineering roles.
It is **not** a commercial product and is **not** affiliated with any vendor. No
proprietary code, assets, or branding from any company is reproduced.

### The two-stage collapse (the whole thesis)

1. **Findings → Issues** — deduplication: the same problem reported multiple times
   by different tools, or the same tool across scans.
2. **Issues → Remediation Actions** — root-cause correlation: *different* problems
   that share a single fix (same base image, same IaC module, same lockfile).

Stage 2 is where the real differentiation lives. Most projects in this space stop
after stage 1.

### The load-bearing insight

**Deduplication is downstream of asset entity resolution.** You cannot know that
two findings are duplicates until you know that `i-0abc123`, `WIN-SRV-04`,
`10.0.4.12`, and `arn:aws:ec2:us-east-1:...:instance/i-0abc123` are the same
machine. Asset resolution is built first and everything depends on it.

---

## 2. Non-negotiable principles

Apply these in every phase. If a suggestion violates one, reject it.

| # | Principle |
|---|---|
| P1 | **Depth over breadth.** A narrow slice that genuinely dedupes/correlates beats a broad recreation that is mostly mocked out. |
| P2 | **Measured, not asserted.** Every accuracy claim is backed by the eval harness against labeled ground truth. "It seems to work" is not a deliverable. |
| P3 | **Explainable by construction.** Every merge writes a `MergeDecision` with evidence. Every score emits per-factor contributions. No black boxes. |
| P4 | **Deterministic before probabilistic.** Exhaust exact and fingerprint matching before reaching for embeddings. Cheapest tier first. |
| P5 | **Never auto-merge in the uncertain band.** Route to human review. Precision matters more than recall — a false merge hides a real vulnerability. |
| P6 | **Real data first.** Synthetic data amplifies and labels; it does not replace real scanner output. |
| P7 | **Scope discipline is a feature.** The out-of-scope list goes in the README. Saying no is a seniority signal. |

---

## 3. Locked technical decisions

Do not relitigate these in phase chats.

| Layer | Choice |
|---|---|
| Language | Python 3.12 |
| Env / packaging | `uv` |
| Schema / validation | Pydantic v2 |
| Schema standard | OCSF-aligned (Finding classes 2002 / 2003 / 2004) |
| Storage | DuckDB + Parquet (embedded, no server) |
| Dataframes | Polars |
| Graph | NetworkX (connected components / union-find) |
| Fuzzy string | rapidfuzz |
| Embeddings | sentence-transformers, `all-MiniLM-L6-v2` (CPU) |
| ANN / blocking | sklearn `NearestNeighbors` (FAISS only if >100k findings) |
| Classifier | sklearn `LogisticRegression` first (interpretable coefficients) |
| CLI | Typer + Rich |
| API / UI | FastAPI + Streamlit |
| Testing | pytest + Hypothesis |
| Data contracts | pandera |
| Lint / types | ruff + mypy |

**Explicitly rejected** (do not add without a written justification in DESIGN.md):
Kafka, Elasticsearch, Neo4j, Airflow, Prefect, Kubernetes, Postgres, Spark, any
LLM API, React (Streamlit is sufficient), FAISS at current scale.

---

## 4. Repository layout

```
findings-engine/
├── pyproject.toml
├── docker-compose.yml
├── README.md
├── config/
│   ├── scoring.yaml            # risk factor weights
│   ├── controls_map.yaml       # cloud control ID canonicalization
│   └── thresholds.yaml         # dedup tau_high / tau_low
├── docs/
│   ├── DESIGN.md               # the real writeup
│   ├── SCHEMA.md
│   └── METRICS.md              # published accuracy results
├── src/fce/
│   ├── models/                 # Finding, Asset, Issue, RemediationAction, claims
│   ├── connectors/             # trivy, grype, semgrep, bandit, prowler,
│   │                           #   splunk, sentinel, securityhub
│   ├── normalize/              # OCSF mapping, package canon, severity, CVE/CWE
│   ├── resolve/                # asset entity resolution
│   ├── dedupe/                 # tier1_exact, tier2_fingerprint, tier3_semantic
│   ├── correlate/              # root-cause clustering
│   ├── score/                  # risk model + intel clients (EPSS/KEV/NVD/OSV)
│   ├── evaluate/               # metrics + harness
│   ├── synth/                  # labeled synthetic generator
│   ├── store/                  # DuckDB layer
│   ├── api/                    # FastAPI
│   ├── ui/                     # Streamlit
│   └── cli.py
├── tests/
├── data/
│   ├── raw/                    # scanner output (gitignored)
│   ├── intel/                  # EPSS/KEV/NVD caches (gitignored)
│   ├── synthetic/              # generated findings + labels
│   └── fixtures/               # small committed samples for tests
└── targets/                    # cloned vulnerable apps (gitignored)
```

---

## 5. Core data model (canonical — all phases use these)

```python
# ---- Identity & provenance ----------------------------------------------
class ClaimStrength(str, Enum):
    STRONG = "strong"   # globally unique, safe to merge on alone
    WEAK   = "weak"     # needs corroboration (hostname, IP, short name)

class IdentityClaimKind(str, Enum):
    AWS_INSTANCE_ID       = "aws_instance_id"
    AWS_ARN               = "aws_arn"
    K8S_UID               = "k8s_uid"
    CONTAINER_IMAGE_DIGEST= "container_image_digest"
    MAC_ADDRESS           = "mac_address"
    HOSTNAME              = "hostname"
    FQDN                  = "fqdn"
    PRIVATE_IP            = "private_ip"
    PUBLIC_IP             = "public_ip"
    REPO_URL              = "repo_url"
    CLOUD_RESOURCE_ID     = "cloud_resource_id"

class IdentityClaim(BaseModel):
    kind: IdentityClaimKind
    value: str                 # normalized: lowercase, stripped
    strength: ClaimStrength
    observed_at: datetime
    source: str

class ProvenanceClaimKind(str, Enum):
    AMI_ID                = "ami_id"
    BASE_IMAGE_DIGEST     = "base_image_digest"
    IAC_MODULE            = "iac_module"
    HELM_CHART            = "helm_chart"
    PACKAGE_MANIFEST      = "package_manifest"
    PIPELINE_ID           = "pipeline_id"

class ProvenanceClaim(BaseModel):
    kind: ProvenanceClaimKind
    value: str

# ---- Finding (the canonical normalized record) --------------------------
class FindingType(str, Enum):
    VULNERABILITY    = "vulnerability"      # OCSF 2002
    MISCONFIGURATION = "misconfiguration"   # OCSF 2003
    SAST             = "sast"               # OCSF 2002 variant
    DETECTION        = "detection"          # OCSF 2004
    SECRET           = "secret"

# ---- Phase 0 additions (justified in docs/normalization-notes.md) -----------
class SeverityMethod(str, Enum):          # how severity_normalized was derived
    CVSS            = "cvss"               # CVSS base score x10; source-independent
    NATIVE_MAP      = "native_map"         # mapped from the scanner's label
    IMPUTED_DEFAULT = "imputed_default"    # no data (UNKNOWN/missing) -> neutral 50

class FixState(str, Enum):                # NOT_FIXED (no fix) != UNKNOWN (undetermined)
    FIXED     = "fixed"
    NOT_FIXED = "not_fixed"
    WONT_FIX  = "wont_fix"
    UNKNOWN   = "unknown"

class ScanStatus(str, Enum):              # only SCANNED licenses "absence => clean"
    SCANNED = "scanned"                   # full coverage; 0 findings => genuinely clean
    PARTIAL = "partial"                   # ran but coverage limited (e.g. EOSL distro)
    SKIPPED = "skipped"                   # did not meaningfully scan
    ERROR   = "error"

class Finding(BaseModel):
    finding_id: str              # uuid5(NAMESPACE, f"{source}:{source_native_id}")
    source: str                  # "trivy" | "grype" | "splunk" | ...
    source_native_id: str
    ocsf_class_uid: int
    finding_type: FindingType

    title: str
    description: str | None
    severity_native: str | None  # retained verbatim per source; never discarded
    severity_normalized: int     # 0-100, see normalize/severity.py
    severity_method: SeverityMethod  # Phase 0 addition: imputed vs measured severity

    vuln_id: str | None = None   # Phase 0: scanner's primary advisory id (CVE/GHSA/DLA);
                                 #   the Tier 2 fingerprint keys on this, not cve_ids
    cve_ids: list[str] = []
    cwe_ids: list[str] = []
    cvss_vector: str | None = None

    package_name: str | None = None      # canonicalized
    package_ecosystem: str | None = None # pypi|npm|deb|rpm|maven|go
    installed_version: str | None = None
    fixed_versions: list[str] = []      # Phase 0: list not scalar (Trivy str vs Grype array)
    fix_state: FixState | None = None   # Phase 0: no-fix-available != undetermined

    repo: str | None = None
    file_path: str | None = None         # normalized, repo-relative
    line_start: int | None = None
    line_end: int | None = None
    snippet_hash: str | None = None      # whitespace/identifier-normalized

    rule_id: str | None = None
    rule_family: str | None = None
    mitre_techniques: list[str] = []
    control_id: str | None = None        # canonicalized via controls_map.yaml

    identity_claims: list[IdentityClaim] = []
    provenance_claims: list[ProvenanceClaim] = []

    first_seen: datetime
    last_seen: datetime
    raw: dict                    # original payload, always retained

# ---- Scan coverage (Phase 0 addition) -----------------------------------
# Absence of findings is NOT evidence of safety. Gate any "clean" inference on
# coverage_trustworthy; a source can return zero findings because it skipped the
# asset (e.g. Trivy on an EOSL distro) rather than because it found nothing.
class ScanOutcome(BaseModel):
    source: str
    asset_ref: str               # image digest / target string (pre-resolution)
    status: ScanStatus
    eosl: bool = False
    os_family: str | None = None
    os_name: str | None = None
    reason: str | None = None
    finding_count: int = 0
    scanned_at: datetime
    raw: dict = {}
    # coverage_trustworthy: True only when status==SCANNED and not eosl

# ---- Downstream entities -------------------------------------------------
class Asset(BaseModel):
    asset_id: str                # stable hash of strongest identity claim
    primary_identifier: str
    asset_type: str              # host|container|repo|cloud_resource|identity
    identity_claims: list[IdentityClaim]
    environment: str | None      # prod|staging|dev
    criticality: int | None      # 1-5
    internet_facing: bool | None
    data_classification: str | None
    merge_provenance: list["MergeDecision"] = []

class Issue(BaseModel):
    issue_id: str
    fingerprint: str
    asset_id: str
    finding_type: FindingType
    canonical_title: str
    member_finding_ids: list[str]
    contributing_sources: list[str]
    corroboration_count: int     # distinct sources agreeing
    merge_decisions: list["MergeDecision"]

class RemediationAction(BaseModel):
    action_id: str
    root_cause_kind: str         # base_image|iac_module|lockfile|iam_policy|single
    root_cause_value: str
    fix_description: str
    resolved_issue_ids: list[str]
    affected_asset_ids: list[str]
    score: float                 # 0-100
    factor_contributions: dict[str, float]
    explanation: str             # plain-language "why this rank"

class MergeDecision(BaseModel):
    decision_id: str
    # Phase 1 addition: "identity" = asset entity resolution (the resolver emits the
    # same audit record for asset merges and refusals). The rest are finding->issue
    # dedup tiers.
    tier: Literal["identity", "exact", "fingerprint", "semantic", "manual"]
    left_id: str
    right_id: str
    merged: bool
    confidence: float
    evidence: dict               # matched fields, similarity scores, block key
    decided_at: datetime
```

---

## 6. Pipeline stages and the CLI surface

```
ingest → normalize → resolve → dedupe → correlate → score → serve
```

```bash
fce ingest    --source trivy --path data/raw/trivy/
fce resolve                                    # build asset graph
fce dedupe    --tier all                       # findings -> issues
fce correlate                                  # issues -> remediation actions
fce enrich    --intel epss,kev                 # refresh threat intel cache
fce score                                      # rank actions
fce evaluate  --dataset data/synthetic/        # precision/recall/reduction
fce serve                                      # FastAPI + Streamlit
fce synth     --assets 500 --findings 20000    # generate labeled data
```

---

## 7. Phase map

| Phase | Title | Est. effort | Gate to pass |
|---|---|---|---|
| 0 | Foundation & Schema | 1 wk | 2 sources ingest into DuckDB |
| 1 | Asset Resolution & Deterministic Dedup | 2 wk | Reduction ratio reported |
| 2 | Synthetic Data & Eval Harness | 1 wk | **Confusion matrix printed** |
| 3 | Source Expansion (Splunk / Sentinel / AWS) | 2 wk | 6 sources, metrics hold |
| 4 | Semantic Dedup (Tier 3) | 2 wk | F1 improves, review band works |
| 5 | Root-Cause Correlation | 1.5 wk | Issues → actions collapse |
| 6 | Prioritization & Scoring | 1 wk | Explainable ranked queue |
| 7 | Interface, Packaging & Demo | 1 wk | `docker compose up` works |
| 8 | Portfolio & Launch | 1 wk | README + DESIGN.md + published |

**Phase 2 is the credibility gate.** Do not proceed past it without a working
confusion matrix. If time runs short, cut Phase 3 sources or Phase 5 — never
cut Phase 2.

---

## 8. Metrics that must be tracked from Phase 2 onward

Recorded in `docs/METRICS.md`, regenerated by `fce evaluate`:

- **Pairwise dedup**: precision, recall, F1 — reported *per tier* and overall
- **Cluster quality**: B-cubed precision/recall (better than ARI for entity
  resolution because it handles singleton clusters correctly)
- **Reduction ratio**: `raw_findings → issues → remediation_actions`
- **Asset resolution**: apparent assets → resolved assets, plus false-merge count
- **Ranking quality**: precision@10 and NDCG against analyst-labeled priority
- **Review band volume**: % of pairs routed to human review (target: <8%)
- **Runtime**: wall-clock per stage at 10k / 100k findings
- **Failure taxonomy**: categorized examples of false merges and missed merges

---

## 9. How to use this in a phase chat

1. Paste this file.
2. Paste the `PHASE-N` brief.
3. Add one line of current state: what exists, what broke, what you want out
   of this session.
4. Ask for the specific deliverable, not "help me with phase N".

Do not ask a phase chat to redesign the schema or re-pick the stack. Those are
settled here. If a phase chat proposes a change to this document, note it and
apply it here so later phases stay consistent.
