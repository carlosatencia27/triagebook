"""Parsers de entrada. Se agregan mas via entry point `triagebook.parsers`.

Un parser es `(texto, nombre_archivo) -> iterable de RawFinding | ParseIssue`.
"""
import codecs
import json
import logging
import math
import re
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime
from importlib.metadata import entry_points
from ipaddress import ip_address
from urllib.parse import urlsplit

from .models import ARTIFACT, ParseIssue, RawFinding, Severity

Parser = Callable[[str, str], Iterable[RawFinding | ParseIssue]]
DEFAULT_PORTS = {"http": 80, "https": 443}
# `{{randstr}}` de Nuclei es un KSUID nuevo en cada corrida; sin esto duplicaria hallazgos.
RANDSTR = re.compile(r"(?<![0-9A-Za-z])[23][0-9A-Za-z]{26}(?![0-9A-Za-z])")


def load_parsers() -> dict[str, Parser]:
    """Parsers instalados. Un plugin roto se avisa y se omite."""
    found: dict[str, Parser] = {}
    for ep in entry_points(group="triagebook.parsers"):
        try:
            found[ep.name] = ep.load()
        except Exception as e:  # codigo de terceros: puede fallar de cualquier forma
            logging.warning("plugin_failed", extra={"fields": {"plugin": ep.name, "error": str(e)}})
    return found


def decode(data: bytes) -> str:
    """Decodifica UTF-8 y tambien UTF-16, que es lo que escribe `>` en PowerShell 5."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")


def location_host(raw: str) -> str:
    """Host tal como se guarda en un hallazgo, sea de red o `artifact:`."""
    return raw if raw.startswith(ARTIFACT) else normalize_location(raw)[0]


def normalize_location(raw: str) -> tuple[str, str]:
    """Devuelve `(host, url)` sin credenciales, fragmento ni valores de query."""
    raw = raw.strip()
    try:
        ip = ip_address(raw)
        return str(ip), f"[{ip}]" if ip.version == 6 else str(ip)
    except ValueError:
        pass
    parts = urlsplit(raw if "://" in raw else f"//{raw}")
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise ValueError(f"sin host: {raw[:80]!r}")
    netloc = f"[{host}]" if ":" in host else host
    if parts.port and parts.port != DEFAULT_PORTS.get(parts.scheme):
        netloc += f":{parts.port}"
    names = sorted({kv.split("=")[0] for kv in parts.query.split("&") if "=" in kv})
    query = "?" + "&".join(names) if names else ""
    if parts.scheme:
        return host, f"{parts.scheme}://{netloc}{parts.path or '/'}{query}"
    return host, f"{netloc}{parts.path}{query}"


def parse_nuclei(text: str, name: str) -> Iterator[RawFinding | ParseIssue]:
    """Lee `nuclei -jsonl` (un evento por linea) o `nuclei -json-export` (arreglo)."""
    if text.lstrip().startswith("["):
        try:
            events = json.loads(text)
        except (ValueError, RecursionError) as e:
            yield ParseIssue(name, f"JSON invalido: {e}")
            return
        records = ((f"{name}#{i}", e) for i, e in enumerate(events, 1))
    else:
        # split("\n") y no splitlines(): U+2028 es valido dentro de un string JSON.
        records = ((f"{name}:{i}", s) for i, s in enumerate(text.split("\n"), 1) if s.strip())
    for ref, record in records:
        try:
            finding = _nuclei_event(json.loads(record) if isinstance(record, str) else record, ref)
        except (KeyError, ValueError, TypeError, AttributeError, RecursionError) as e:
            yield ParseIssue(ref, f"{type(e).__name__}: {str(e)[:160]}")
            continue
        if finding:
            yield finding


def _nuclei_event(ev: dict, ref: str) -> RawFinding | None:
    if ev.get("matcher-status") is False:  # `-matcher-status` tambien emite los que NO dieron
        return None
    info = ev["info"]
    classification = info.get("classification") or {}
    host, url = normalize_location(ev.get("matched-at") or ev["host"])
    url = RANDSTR.sub("{randstr}", url)
    seen = datetime.fromisoformat(ev["timestamp"])
    severity = str(info.get("severity", "")).lower()
    return RawFinding(
        source="nuclei",
        rule_id=ev["template-id"],
        name=info.get("name") or ev["template-id"],
        severity=severity if severity in Severity.__members__ else Severity.unknown,
        url=url,
        host=host,
        ip=_ip_of(ev, host),
        matcher=ev.get("matcher-name") or ev.get("extractor-name") or "",
        cves=tuple(c.upper() for c in _strings(classification.get("cve-id"))),
        cvss=number(classification.get("cvss-score"), 10),
        epss=number(classification.get("epss-score"), 1),
        remediation=info.get("remediation") or "",
        references=_strings(info.get("reference")),
        ref=ref,
        seen_at=seen.astimezone(UTC) if seen.tzinfo else seen.replace(tzinfo=UTC),
    )


def _ip_of(ev: dict, host: str) -> str | None:
    """La IP solo vale si el match fue en el mismo host (no tras una redireccion)."""
    try:
        if normalize_location(ev["host"])[0] == host:
            return str(ip_address(ev["ip"]))
    except (KeyError, ValueError, AttributeError):
        pass
    return None


def _strings(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        value = value.split(",")
    return tuple(str(v).strip() for v in value) if isinstance(value, list) else ()


def number(value: object, top: float) -> float | None:
    try:
        n = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return min(max(n, 0.0), top) if math.isfinite(n) else None
