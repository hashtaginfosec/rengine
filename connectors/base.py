"""One directory per connector, auto-discovered."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

from shared.definitions.vulnerabilities import Scanner

CLIENT_DIR = Path("/app/binaries")
_NUMBER = re.compile(r"\d+")


def release_key(name: str, pattern: str) -> tuple[tuple[int, ...], str]:
    """Orders client files by the release numbers their wildcard matched, then by name."""
    prefix, _, suffix = pattern.partition("*")
    core = name[len(prefix) : len(name) - len(suffix) if suffix else None]
    return tuple(int(part) for part in _NUMBER.findall(core)), name


@dataclass(frozen=True)
class SetupStep:
    title: str
    detail: str
    control: str | None = None


class Connector:
    """A source of findings for this instance: a proxy, or an external integration."""

    kind: str = ""
    title: str = ""
    short_title: str = ""
    # the scanner name recorded on findings this connector produces
    scanner: str = Scanner.MANUAL.value
    # True when findings arrive over the API rather than from proxy traffic;
    # the UI hides the proxy-only settings and panels for these
    ingest: bool = False

    @property
    def client_file(self) -> str:
        """The downloadable client, if the connector ships one."""
        return ""

    def setup(self) -> list[SetupStep]:
        """The steps shown when connecting. None by default."""
        return []

    def spec(self) -> dict:
        return {
            "kind": self.kind,
            "title": self.title,
            "short_title": self.short_title or self.title,
            "client_file": self.client_file,
            "ingest": self.ingest,
            "steps": [asdict(step) for step in self.setup()],
        }


class ProxyConnector(Connector):
    """A proxy this instance can receive traffic from."""

    client_pattern: str = ""

    @property
    def client_file(self) -> str:
        """The highest client release in the clients directory."""
        if not self.client_pattern:
            return ""
        names = [path.name for path in CLIENT_DIR.glob(self.client_pattern)]
        if not names:
            return ""
        return max(names, key=lambda name: release_key(name, self.client_pattern))

    def setup(self) -> list[SetupStep]:
        raise NotImplementedError


class IngestConnector(Connector):
    """An external tool that posts findings to this instance over the API."""

    scanner: str = Scanner.INTEGRATION.value
    ingest: bool = True
