"""Formatos de salida. Todo texto que vino de un target se trata como hostil."""
import csv
import html
import io
import re
import unicodedata
from collections.abc import Sequence
from urllib.parse import quote

from rich.table import Table
from rich.text import Text

from . import __version__
from .models import ARTIFACT, Finding, Status

HOME = "https://github.com/carlosatencia27/triagebook"
LEVEL = {"critical": "error", "high": "error", "medium": "warning"}
SECURITY_SEVERITY = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5}
STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}


def clean(text: str) -> str:
    """Quita caracteres de control y bidi: evitan inyectar secuencias en la terminal."""
    flat = (" " if c in "\r\n\t" else c for c in text)
    return "".join(c for c in flat if unicodedata.category(c) not in ("Cc", "Cf"))


def group(findings: Sequence[Finding]) -> list[dict]:
    """Una fila por regla, con los hosts afectados. Mantiene el orden por prioridad."""
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.rule_id, f.matcher), []).append(f)
    rows = [
        {
            "priority": max(f.priority for f in fs), "severity": fs[0].severity.value, "rule_id": rule,
            "matcher": matcher, "name": fs[0].name, "count": len(fs),
            "hosts": sorted({f.host for f in fs}), "ids": [f.id for f in fs],
        }
        for (rule, matcher), fs in groups.items()
    ]
    return sorted(rows, key=lambda r: (-r["priority"], -r["count"], r["rule_id"]))


def _rule(rule_id: str, matcher: str) -> str:
    return f"{rule_id}:{matcher}" if matcher else rule_id


def _cells(rows: Sequence[Finding | dict]) -> tuple[list[str], list[list[str]]]:
    if rows and isinstance(rows[0], dict) and "before" in rows[0]:
        head = ["Prio", "Sev", "Antes", "Ahora", "ID", "Regla", "Nombre", "URL"]
        body = [[r["priority"], r["severity"], r["before"] or "-", r["after"] or "-", r["id"][:8],
                 _rule(r["rule_id"], r["matcher"]), r["name"], r["url"]] for r in rows]
    elif rows and isinstance(rows[0], dict):
        head = ["Prio", "Sev", "Cant", "Regla", "Nombre", "Hosts"]
        body = [[r["priority"], r["severity"], r["count"], _rule(r["rule_id"], r["matcher"]), r["name"],
                 ", ".join(r["hosts"][:3]) + (f" +{len(r['hosts']) - 3}" if len(r["hosts"]) > 3 else "")]
                for r in rows]
    else:
        head = ["Prio", "Sev", "Estado", "ID", "Regla", "Nombre", "URL"]
        body = [[f.priority, f.severity.value, f.status.value + (" (ausente)" if f.missing_since else ""),
                 f.id[:8], _rule(f.rule_id, f.matcher), f.name, f.url] for f in rows]
    return head, [[clean(str(c)) for c in row] for row in body]


def to_table(rows: Sequence[Finding | dict]) -> Table:
    head, body = _cells(rows)
    table = Table(box=None, pad_edge=False)
    for name in head:
        table.add_column(name, no_wrap=name in ("Prio", "Sev", "ID"), overflow="fold")
    for row in body:
        table.add_row(*(Text(c, style=STYLE.get(row[1], "") if i < 2 else "") for i, c in enumerate(row)))
    return table


def to_markdown(rows: Sequence[Finding | dict]) -> str:
    head, body = _cells(rows)

    def line(cells: Sequence[str]) -> str:
        return "| " + " | ".join(cells) + " |"

    def safe(text: str) -> str:
        for char in "\\`*_[]|":
            text = text.replace(char, "\\" + char)
        return html.escape(text, quote=False)

    return "\n".join([line(head), line(["---"] * len(head)), *(line([safe(c) for c in r]) for r in body)])


JIRA_PRIORITY = ((80, "Highest"), (60, "High"), (35, "Medium"), (15, "Low"), (0, "Lowest"))


def to_jira_csv(findings: Sequence[Finding]) -> str:
    """CSV para el importador de Jira. La etiqueta `triagebook-ID` permite detectar repetidos."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["Summary", "Issue Type", "Priority", "Labels", "Labels", "Description"])
    for f in findings:
        lines = [f"URL: {f.url}", f"Regla: {_rule(f.rule_id, f.matcher)}",
                 f"Prioridad: {f.priority} ({', '.join(f.reasons)})", f"Evidencia: {f.ref}"]
        if f.remediation:
            lines.append(f"Solucion: {f.remediation}")
        lines += [f"Referencia: {r}" for r in f.references]
        # Cada celda empieza con texto propio: ningun dato del target puede volverse formula.
        summary = f"[{f.severity.value.upper()}] {clean(f.name)} - {clean(f.host)}"[:250]
        writer.writerow([summary, "Bug", next(name for floor, name in JIRA_PRIORITY if f.priority >= floor),
                         "triagebook", f"triagebook-{f.id}", "\n".join(_jira_text(x) for x in lines)])
    return out.getvalue().rstrip("\n")


def _jira_text(text: str) -> str:
    """Desactiva macros, menciones e imagenes del wiki de Jira."""
    return re.sub(r"([\[\]{}!|])", r"\\\1", clean(text))


def _sarif_uri(url: str) -> str:
    """Ruta relativa: GitHub rechaza URIs absolutas que no correspondan a un archivo."""
    path = url.rpartition("://")[2].removeprefix(ARTIFACT).strip("/")
    return "/".join(p.replace(".", "%2E") if p in (".", "..") else quote(p, safe="{}") for p in path.split("/"))


def to_sarif(findings: Sequence[Finding]) -> dict:
    """SARIF 2.1.0 con los campos que exige GitHub code scanning."""
    rules: dict[str, dict] = {}
    worst: dict[str, float] = {}
    results = []
    for f in findings:
        severity = f.cvss if f.cvss is not None else SECURITY_SEVERITY.get(f.severity, 0.0)
        worst[f.rule_id] = max(severity, worst.get(f.rule_id, 0.0))
        rule = rules.setdefault(f.rule_id, {
            "id": f.rule_id, "shortDescription": {"text": f.name}, "fullDescription": {"text": f.name},
            "help": {"text": f.remediation or f"{f.name}. Sin remediacion indicada por el escaner."},
            "properties": {"tags": ["security"]},
        })
        if worst[f.rule_id] > 0:  # GitHub no admite 0.0
            rule["properties"]["security-severity"] = str(worst[f.rule_id])
        if link := next((r for r in f.references if r.startswith("https://")), None):
            rule.setdefault("helpUri", link)
        result = {
            "ruleId": f.rule_id, "level": LEVEL.get(f.severity, "note"),
            "message": {"text": f"{f.name} en {f.url}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(f.url)},
                    "region": {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 1},
                },
                "logicalLocations": [{"fullyQualifiedName": f.url}],
            }],
            # GitHub solo usa primaryLocationLineHash para no duplicar alertas.
            "partialFingerprints": {"primaryLocationLineHash": f.id, "triagebook/v1": f.id},
            "properties": {"priority": f.priority, "status": f.status.value, "reasons": list(f.reasons)},
        }
        if f.status in (Status.false_positive, Status.accepted):
            result["suppressions"] = [{"kind": "external", "status": "accepted", "justification": f.status.value}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "triagebook", "version": __version__, "informationUri": HOME, "rules": list(rules.values())}},
                  "results": results}],
    }
