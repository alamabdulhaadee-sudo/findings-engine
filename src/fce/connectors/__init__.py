"""Connectors. A dict of instances — not a plugin framework (Phase 0 trap)."""

from fce.connectors.bandit import BanditConnector
from fce.connectors.base import Connector, IngestContext, ScanResult
from fce.connectors.grype import GrypeConnector
from fce.connectors.semgrep import SemgrepConnector
from fce.connectors.tfsec import TfsecConnector
from fce.connectors.trivy import TrivyConnector
from fce.connectors.trivy_iac import TrivyIacConnector

CONNECTORS: dict[str, Connector] = {
    "trivy": TrivyConnector(),
    "grype": GrypeConnector(),
    "semgrep": SemgrepConnector(),  # SAST (SARIF)
    "bandit": BanditConnector(),  # SAST (Python JSON)
    "tfsec": TfsecConnector(),  # misconfiguration (Terraform)
    "trivy-iac": TrivyIacConnector(),  # misconfiguration (trivy config)
}

__all__ = ["CONNECTORS", "Connector", "IngestContext", "ScanResult"]
