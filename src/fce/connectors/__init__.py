"""Connectors. A dict of instances — not a plugin framework (Phase 0 trap)."""

from fce.connectors.base import Connector, IngestContext, ScanResult
from fce.connectors.grype import GrypeConnector
from fce.connectors.trivy import TrivyConnector

CONNECTORS: dict[str, Connector] = {
    "trivy": TrivyConnector(),
    "grype": GrypeConnector(),
}

__all__ = ["CONNECTORS", "Connector", "IngestContext", "ScanResult"]
