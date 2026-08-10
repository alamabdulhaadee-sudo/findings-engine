# PHASE 3 — Source Expansion

**Effort:** ~2 weeks (20–25 hrs) · **Gate:** 6 sources ingesting, Phase 2 metrics hold or improve

---

## Objective

Go from 2 sources to 6, spanning genuinely different finding types. This is where
the project stops being "a CVE deduper" and becomes a **multi-source correlation
engine** — which is the thing a SOC hiring manager cares about.

Order matters. Add sources in ascending order of setup pain so a stalled account
signup never blocks progress.

| Order | Source | Type | Setup cost |
|---|---|---|---|
| 1 | Semgrep + Bandit | SAST | none |
| 2 | Checkov / tfsec / Trivy-IaC | Misconfiguration | none |
| 3 | AWS Security Hub + GuardDuty | Mixed (ASFF) | free tier |
| 4 | Splunk | Detection | free dev license |
| 5 | Microsoft Sentinel | Detection (KQL) | Azure trial |

---

## 3.1 — SAST connectors (Semgrep, Bandit)

**Data:** clone the vulnerable targets and scan with both.

```bash
cd targets && git clone https://github.com/juice-shop/juice-shop
git clone https://github.com/OWASP/NodeGoat
git clone https://github.com/we45/Vulnerable-Flask-App
cd ..
semgrep --config auto --sarif -o data/raw/semgrep/juice-shop.sarif targets/juice-shop
bandit -r targets/Vulnerable-Flask-App -f json -o data/raw/bandit/vfa.json
```

**Why this pair matters:** Semgrep and Bandit flag the *same* Python
vulnerabilities in different vocabulary. That is the purest cross-tool dedup test
available for free, and it exercises a completely different fingerprint path
(`repo/file/cwe/snippet_hash`) than the CVE path you built in Phase 1.

**Build a shared SARIF parser.** Semgrep, Trivy-IaC, CodeQL, and several others
all emit SARIF. One parser covers four tools — good engineering and a good
README line.

**The `snippet_hash` implementation lands here.** Normalize before hashing:
collapse whitespace, strip comments, optionally alpha-rename local identifiers.
Test it: the hash must survive a reformat of the surrounding file but must differ
for a genuinely different sink two lines away. Write both tests.

**Identity claims:** `repo_url` (STRONG) from git remote, plus commit SHA in
metadata. **Provenance:** `package_manifest` path — this is what lets Phase 5
group "12 findings all from one vulnerable dependency in one lockfile."

---

## 3.2 — IaC / cloud posture connectors

```bash
checkov -d targets/terragoat -o json > data/raw/checkov/terragoat.json
tfsec targets/terragoat --format json > data/raw/tfsec/terragoat.json
trivy config --format json -o data/raw/trivy-iac/terragoat.json targets/terragoat
```

Three tools, one TerraGoat repo, massive overlap in different vocabularies. This
is what forces `config/controls_map.yaml` to become real.

**The control mapping is the actual work here.** Build it empirically:

1. Extract every distinct `(tool, rule_id, title)` triple your scans produce
2. Group by what they actually check
3. Assign an internal control key (`S3_PUBLIC_READ`, `IAM_WILDCARD_ACTION`,
   `SG_UNRESTRICTED_INGRESS`, ...)
4. Where a CIS or NIST 800-53 mapping exists in the tool output, record it — free
   cross-framework linkage and a genuine credibility signal

Expect ~40–80 controls covering the bulk of your findings. **Do not attempt a
complete mapping.** Track coverage as a metric: "control_id mapped for 84% of
misconfiguration findings" is an honest, useful number.

**Provenance:** `iac_module` from the Terraform file path / module block. Phase 5
depends on this being populated correctly.

---

## 3.3 — AWS Security Hub + GuardDuty

**Free data generation:**

```bash
aws guardduty create-sample-findings --detector-id <id> \
  --finding-types "UnauthorizedAccess:EC2/SSHBruteForce" \
                  "Recon:EC2/PortProbeUnprotectedPort"
aws securityhub get-findings --max-items 500 > data/raw/securityhub/findings.json
```

Enable the AWS Foundational Security Best Practices standard on an empty account —
it will produce genuine config findings within an hour or two. **Set a $5 billing
alarm first.**

**Why this source is disproportionately valuable:** ASFF is a real production
format, Security Hub natively emits **OCSF**, and it gives you both
misconfiguration and detection findings in one connector. It also supplies the
richest identity claims you will get — instance IDs, ARNs, account IDs, and
region — which meaningfully exercises the Phase 1 resolver.

**Identity claims:** `aws_instance_id`, `aws_arn`, `cloud_resource_id`, plus
`private_ip`/`public_ip` from `Resources[].Details`. **Provenance:** `ami_id` from
EC2 instance details — this is the key to the flagship Phase 5 demo.

---

## 3.4 — Splunk connector

Free Splunk Enterprise dev license, 500 MB/day. Load a **BOTS dataset**
(`splunk/botsv3` on GitHub) — real attack telemetry.

Write 8–12 SPL detections that produce alerts mapped to MITRE techniques. Don't
over-invest here; the point is generating realistic detection findings, not
building a detection library. Something like:

- Failed logon spike per host
- Suspicious PowerShell encoded command
- Rare parent/child process pair
- Outbound connection to a newly-seen domain
- Cleartext credential in a command line

**Connector:** `splunk-sdk`, run saved searches or ad-hoc SPL, page results.
Configure the search window and time bucket in `config/connectors.yaml`.

```python
service = splunklib.client.connect(host=..., port=8089, token=...)
job = service.jobs.create(spl, earliest_time="-7d", latest_time="now")
```

**Identity claims:** `hostname`, `private_ip`, sometimes `mac_address` — mostly
WEAK. This is exactly what stress-tests your time-windowed weak-claim logic from
Phase 1, and it will probably surface false merges. Good. Fix them and record the
before/after in METRICS.md.

**Fingerprint path:** the `DETECTION` branch — `(asset, technique, rule_family,
time_bucket)`. Tune the bucket; a 1-hour default is a starting guess, not an
answer.

---

## 3.5 — Microsoft Sentinel connector

Most annoying setup, so do it last. Azure free trial, deploy the **Microsoft
Sentinel Training Lab** from Content Hub — it seeds a workspace with realistic
incidents.

```python
from azure.monitor.query import LogsQueryClient
from azure.identity import DefaultAzureCredential

client = LogsQueryClient(DefaultAzureCredential())
resp = client.query_workspace(workspace_id, kql, timespan=timedelta(days=7))
```

KQL to pull incidents and alerts:

```kusto
SecurityAlert
| where TimeGenerated > ago(7d)
| project TimeGenerated, AlertName, AlertSeverity, Description,
          Entities, Techniques, ProviderName, SystemAlertId
```

Parse the `Entities` JSON — it carries host, IP, account, and file entities, which
map directly onto your `IdentityClaim` model. This is the cleanest entity data of
any source and a nice contrast to Splunk's messier claims.

**If the trial expires:** your connector code still demonstrates the skill.
Snapshot the query results to JSON fixtures and keep the connector working in
replay mode. Note it honestly in the README.

---

## Cross-cutting work in this phase

### Connector config

`config/connectors.yaml` — credentials via env var references (never literals),
per-source time windows, rate limits, retry policy. Add `.env.example`; ensure
`.env` is gitignored. A reviewer noticing hardcoded credentials in a *security*
project is a fatal impression.

### Replay mode

Every connector supports `--replay <path>` reading committed fixtures. This makes
the project runnable by anyone without accounts — essential for Phase 7's
`docker compose up` demo, and essential for CI.

### Re-run the eval

After each source lands, re-run `fce evaluate`. Watch for:

- **Precision drop** → the new source's identity claims are causing false merges.
  Usually weak claims. Investigate before adding the next source.
- **Recall drop** → the new source's findings aren't fingerprinting. Check the
  unfingerprintable bucket count.
- **Runtime blowup** → your pair generation is going quadratic. Phase 4's
  blocking will fix it, but note where it started to hurt.

Record metrics after each source in `docs/METRICS.md` as a table. "Precision held
at 0.98 across six sources" is a much stronger claim than a single snapshot, and
the per-source progression is genuinely interesting to a reviewer.

---

## Acceptance criteria

- [ ] Six sources ingest, each with `--replay` fixture mode
- [ ] All five `FindingType` branches exercised by real data
- [ ] `controls_map.yaml` covers ≥75% of misconfiguration findings; coverage
      reported as a metric
- [ ] Semgrep and Bandit findings for the same Python vulnerability merge into
      one issue
- [ ] Checkov / tfsec / Trivy-IaC findings for the same TerraGoat misconfiguration
      merge into one issue with `corroboration_count == 3`
- [ ] No credentials in the repo; `.env.example` present
- [ ] `docs/METRICS.md` shows the per-source progression table
- [ ] Precision has not degraded below 0.95 with all six sources

---

## Traps

- **Do not add a seventh source.** Linear effort, near-zero marginal signal. Depth
  on correlation logic is what you are being evaluated on.
- **Do not let Sentinel setup block the phase.** It is last for a reason.
- **Do not skip replay mode.** Without it, nobody can run your project, which
  defeats the entire portfolio purpose.
- **Do not paper over a precision drop** by raising thresholds. Find the actual
  false merge and fix the cause.
- **Do not hardcode a time bucket** without testing 15min / 1h / 4h and reporting
  the effect on recall. That comparison is a great README paragraph.

---

## Kickoff prompt for the Phase 3 chat

> I'm starting Phase 3. Phases 0–2 complete: Trivy + Grype ingestion, asset
> resolution, Tier 1+2 dedup, labeled synthetic generator, and eval harness.
> Current metrics: precision [X], recall [Y], reduction [Z:1].
>
> I want to add sources in this order: Semgrep+Bandit (SAST), Checkov+tfsec
> (IaC), AWS Security Hub+GuardDuty, Splunk, Sentinel.
>
> Start with 1 and 2 only in this session:
> 1. A shared SARIF parser covering Semgrep, Trivy-IaC, and CodeQL
> 2. `src/fce/connectors/bandit.py`
> 3. `src/fce/normalize/snippet.py` — the `snippet_hash` implementation, with
>    tests proving it survives reformatting but differs for a different sink
> 4. `src/fce/connectors/checkov.py` and `tfsec.py`
> 5. A script that extracts every distinct (tool, rule_id, title) from my scans
>    and scaffolds `config/controls_map.yaml` for me to fill in
> 6. `--replay` mode support in the connector protocol
>
> Then re-run eval and tell me what to look for in the metric changes.
