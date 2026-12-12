"""Parser de `trivy ... -f json`: vulnerabilidades, malas configuraciones y secretos.

El "host" es el artefacto analizado (`artifact:nombre`), que scope.yaml debe incluir.
"""
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime

from .models import ARTIFACT, ParseIssue, RawFinding, Severity
from .parsers import number


def parse_trivy(text: str, name: str) -> Iterator[RawFinding | ParseIssue]:
    try:
        doc = json.loads(text)
        host = ARTIFACT + _artifact(doc["ArtifactName"], doc.get("ArtifactType"))
        seen = datetime.fromisoformat(doc["CreatedAt"])
        seen = seen.astimezone(UTC) if seen.tzinfo else seen.replace(tzinfo=UTC)
        results = doc.get("Results") or []
    except (KeyError, ValueError, TypeError, AttributeError, RecursionError) as e:
        yield ParseIssue(name, f"no es un reporte JSON de Trivy: {type(e).__name__}: {str(e)[:120]}")
        return
    for result in results:
        # El Target de los paquetes del sistema incluye la etiqueta de la imagen: no es estable.
        target = "os-pkgs" if result.get("Class") == "os-pkgs" else result.get("Target", "")
        for kind, build in (("Vulnerabilities", _vulnerability), ("Misconfigurations", _misconfiguration), ("Secrets", _secret)):
            for item in result.get(kind) or []:
                if kind == "Misconfigurations" and item.get("Status") != "FAIL":
                    continue
                ref = f"{name}#{target}/{item.get('VulnerabilityID') or item.get('ID') or item.get('RuleID')}"
                try:
                    severity = str(item.get("Severity", "")).lower()
                    yield RawFinding(
                        source="trivy", host=host, url=f"{host}/{target}", ref=ref, seen_at=seen,
                        severity=severity if severity in Severity.__members__ else Severity.unknown,
                        references=(item["PrimaryURL"],) if item.get("PrimaryURL") else (),
                        **build(item),
                    )
                except (KeyError, ValueError, TypeError, AttributeError) as e:
                    yield ParseIssue(ref, f"{type(e).__name__}: {str(e)[:160]}")


def _artifact(name: str, kind: str | None) -> str:
    """Quita digest y etiqueta: la identidad debe sobrevivir a una imagen nueva."""
    if kind != "container_image":
        return name
    head, slash, last = name.split("@")[0].rpartition("/")
    return head + slash + re.sub(r":[\w.-]+$", "", last)


def _vulnerability(v: dict) -> dict:
    vid, pkg = v["VulnerabilityID"], v["PkgName"]
    scores = [number(c.get(k), 10) or 0.0 for c in (v.get("CVSS") or {}).values() for k in ("V3Score", "V40Score")]
    fixed = v.get("FixedVersion")
    return {
        "rule_id": vid, "name": v.get("Title") or vid, "matcher": pkg,
        "cves": (vid,) if vid.startswith("CVE-") else (), "cvss": max(scores, default=0.0) or None,
        "remediation": f"Actualizar {pkg} de {v.get('InstalledVersion')} a {fixed}" if fixed else "",
    }


def _misconfiguration(m: dict) -> dict:
    return {"rule_id": m["ID"], "name": m.get("Title") or m["ID"], "remediation": m.get("Resolution") or ""}


def _secret(s: dict) -> dict:
    """`Match` y `Code` se descartan: podrian contener el secreto."""
    return {"rule_id": f"secret:{s['RuleID']}", "name": s.get("Title") or s["RuleID"],
            "remediation": "Revocar el secreto y quitarlo del historial"}
