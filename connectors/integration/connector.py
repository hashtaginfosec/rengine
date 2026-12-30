"""A generic integration: any external tool that posts findings over the API."""

from __future__ import annotations

from connectors.base import IngestConnector, SetupStep
from shared.definitions.connectors import ConnectorKind, SetupControl


class IntegrationConnector(IngestConnector):
    kind = ConnectorKind.INTEGRATION.value
    title = "Custom Connector"
    short_title = "Custom"

    def setup(self) -> list[SetupStep]:
        return [
            SetupStep(
                title="Copy the token",
                detail="Copy the connector token. It is shown once.",
                control=SetupControl.CREDENTIALS.value,
            ),
            SetupStep(
                title="Post vulnerabilities",
                detail=(
                    "POST to /api/v1/connectors/vulnerabilities with the header "
                    "Authorization: Bearer <token>. Each vulnerability's url must "
                    "resolve to a target already in this project. Pass source and "
                    "external_id for idempotent re-sends."
                ),
            ),
        ]
