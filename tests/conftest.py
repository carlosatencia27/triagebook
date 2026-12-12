"""Utilidades compartidas. Ninguna prueba abre conexiones de red."""
import json
from datetime import UTC, datetime

import pytest

from triagebook.cli import run
from triagebook.models import RawFinding


def nuclei_event(**over) -> dict:
    """Evento con la forma que emite `nuclei -jsonl`."""
    event = {
        "template-id": "CVE-2021-41773",
        "info": {
            "name": "Apache Path Traversal",
            "severity": "high",
            "classification": {"cve-id": ["cve-2021-41773"], "cvss-score": 7.5, "epss-score": 0.94},
        },
        "type": "http",
        "host": "https://app.acme.test",
        "matched-at": "https://app.acme.test/cgi-bin/x?id=1",
        "ip": "10.0.0.5",
        "timestamp": "2026-01-10T10:00:00.123456789Z",
        "matcher-status": True,
    }
    return event | over


def jsonl(*events: dict) -> str:
    return "\n".join(json.dumps(e) for e in events) + "\n"


def raw(**over) -> RawFinding:
    base = dict(
        source="nuclei", rule_id="r1", name="Rule one", severity="high",
        url="https://app.acme.test/", host="app.acme.test", ref="scan.jsonl:1",
        seen_at=datetime(2026, 1, 10, tzinfo=UTC),
    )
    return RawFinding(**(base | over))


SCOPE = """
engagement: acme-q1
include:
  - {pattern: app.acme.test, criticality: critical}
  - "*.acme.test"
  - 10.0.0.0/24
exclude: ["vpn.acme.test"]
"""


@pytest.fixture
def ws(tmp_path, monkeypatch):
    """Carpeta de trabajo con scope.yaml lista para usar."""
    (tmp_path / "scope.yaml").write_text(SCOPE, encoding="utf-8")
    monkeypatch.setenv("TRIAGEBOOK_DIR", str(tmp_path))
    monkeypatch.setenv("TRIAGEBOOK_ACTOR", "tester")
    return tmp_path


@pytest.fixture
def cli(ws, capsys):
    """Ejecuta la CLI y devuelve (exit_code, lineas JSON de stdout, stderr)."""
    def _run(*argv, text=False):
        code = run([str(a) for a in argv])
        cap = capsys.readouterr()
        out = cap.out if text else [json.loads(x) for x in cap.out.splitlines() if x.strip()]
        return code, out, cap.err
    return _run
