"""Interfaz de linea de comandos.

Datos por stdout, bitacora JSON por stderr.
Salida: 0 = ok, 1 = error (incluye uso incorrecto), 2 = hay hallazgos (`--fail-on`).
"""
import errno
import hashlib
import json
import logging
import os
import sqlite3
import sys
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, date, datetime
from enum import StrEnum
from fnmatch import fnmatchcase
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated

import typer
import yaml
from pydantic import ValidationError
from rich.console import Console
from typer.exceptions import TyperException

from . import __version__
from .config import Workspace
from .errors import TriagebookError
from .models import ACTIVE, Finding, ParseIssue, RawFinding, Status
from .output import group, to_jira_csv, to_markdown, to_sarif, to_table
from .parsers import decode, load_parsers, location_host, parse_nuclei
from .scope import Scope
from .store import Store

log = logging.getLogger("triagebook")
app = typer.Typer(add_completion=False, pretty_exceptions_enable=False,
                  help="Deduplica, prioriza y recuerda hallazgos de Nuclei entre escaneos. No usa la red.")

Pretty = Annotated[bool, typer.Option("--pretty", help="Salida para humanos.")]
Output = Annotated[Path | None, typer.Option("--output", "-o", help="Archivo de salida en UTF-8; en PowerShell usalo en vez de `>`.")]


class Format(StrEnum):
    ndjson = "ndjson"
    json = "json"
    sarif = "sarif"
    md = "md"
    jira = "jira"


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        base = {"ts": datetime.now(UTC).isoformat(timespec="seconds"), "level": record.levelname.lower(),
                "event": record.getMessage()}
        return json.dumps(base | getattr(record, "fields", {}))


def emit(value: object, indent: int | None = None) -> None:
    """JSON en ASCII: seguro en cualquier consola y sin secuencias de escape crudas."""
    write(json.dumps(value, indent=indent))


def write(text: str) -> None:
    """Escribe en stdout. Si el lector se fue (`| head`), descarta el resto sin fallar.

    Asi el comando termina con su codigo real y `--fail-on` no se pierde.
    """
    try:
        sys.stdout.write(text + "\n")
    except OSError as e:
        discard_stdout(e)


def discard_stdout(e: OSError) -> None:
    # Windows informa un pipe cerrado como EINVAL en vez de EPIPE.
    if e.errno != errno.EPIPE and not (os.name == "nt" and e.errno == errno.EINVAL):
        raise e
    null = os.open(os.devnull, os.O_WRONLY)
    os.dup2(null, sys.stdout.fileno())
    os.close(null)


def dump(row: Finding | dict) -> dict:
    return row if isinstance(row, dict) else row.model_dump(mode="json")


def table_text(rows: Sequence[Finding | dict], output: Path | None = None) -> str:
    plain = output is not None or not sys.stdout.isatty()
    console = Console(file=sys.stdout, width=180 if plain else None, no_color=plain or None)
    with console.capture() as captured:
        console.print(to_table(rows) if rows else "Sin hallazgos.", end="")
    return captured.get().rstrip("\n")


def now() -> datetime:
    return datetime.now(UTC)


@app.callback()
def root(
    ctx: typer.Context,
    dir: Annotated[Path, typer.Option("--dir", envvar="TRIAGEBOOK_DIR", help="Carpeta con scope.yaml.")] = Path("."),
) -> None:
    ctx.obj = dir


@app.command()
def version() -> None:
    """Muestra la version."""
    emit({"version": __version__})


@app.command()
def init(
    ctx: typer.Context,
    engagement: Annotated[str, typer.Option(help="Nombre del trabajo.")],
    include: Annotated[list[str], typer.Option(help="Host, *.dominio, IP o CIDR autorizado. Repetible.")],
    exclude: Annotated[list[str] | None, typer.Option(help="Lo que NO se puede tocar. Repetible.")] = None,
) -> None:
    """Crea scope.yaml. Nunca sobrescribe uno existente."""
    data = {"engagement": engagement, "include": include, "exclude": exclude or []}
    try:
        Scope.model_validate(data)
    except ValidationError as e:
        raise TriagebookError(f"Alcance invalido: {e}") from e
    path = ctx.obj / "scope.yaml"
    try:
        with path.open("x", encoding="utf-8") as f:
            yaml.safe_dump(data, f, sort_keys=False, allow_unicode=True)
    except FileExistsError:
        raise TriagebookError(f"{path} ya existe; editalo a mano") from None
    emit({"created": str(path)})


@app.command()
def ingest(
    ctx: typer.Context,
    file: Annotated[str, typer.Argument(help="Salida de `nuclei -jsonl` o `-json-export`. `-` lee de stdin.")],
    covered: Annotated[Path | None, typer.Option(help="Lista de hosts escaneados por completo con TODAS las plantillas: "
                                                      "lo que ya no aparezca en ellos se marca como ausente.")] = None,
    parser: Annotated[str, typer.Option(help="Parser de entrada.")] = "nuclei",
) -> None:
    """Incorpora un escaneo. Repetirlo no duplica nada."""
    ws = Workspace(ctx.obj)
    parsers = load_parsers()
    if parser not in parsers:
        raise TriagebookError(f"Parser desconocido {parser!r}. Disponibles: {', '.join(sorted(parsers))}")
    data = sys.stdin.buffer.read() if file == "-" else Path(file).read_bytes()
    hosts = None
    if covered:
        lines = (s.strip() for s in decode(covered.read_bytes()).split("\n"))
        hosts = {location_host(s) for s in lines if s and not s.startswith("#")}
    items = list(parsers[parser](decode(data), "stdin" if file == "-" else file))
    detail = {"file": file, "sha256": hashlib.sha256(data).hexdigest()}
    with ws.store(create=True) as store:
        emit(_ingest(ws, store, items, hosts, detail, now()))


def _ingest(ws: Workspace, store: Store, items: list[RawFinding | ParseIssue], hosts: set[str] | None,
            detail: dict, when: datetime) -> dict:
    issues = [i for i in items if isinstance(i, ParseIssue)]
    found = [i for i in items if isinstance(i, RawFinding)]
    if issues and not found:
        raise TriagebookError(f"Ningun registro legible. Primer problema en {issues[0].ref}: {issues[0].error}. "
                              f"Si viene de otro escaner, usa --parser: {', '.join(sorted(load_parsers()))}")
    accepted, rejected = [], Counter()
    for f in found:
        verdict = ws.scope.check(f.host, f.ip, f.seen_at.date())
        if verdict.allowed:
            accepted.append(f)
        else:
            rejected[f.host, verdict.reason] += 1
    r = store.ingest(accepted, now=when, covered=hosts, host_only=ws.config.host_only, detail=detail)
    return {
        "new": len(r.new), "seen": len(r.seen), "regressed": len(r.regressed), "missing": len(r.missing),
        "new_ids": r.new, "regressed_ids": r.regressed,
        "rejected": [{"host": h, "reason": why, "count": n} for (h, why), n in rejected.most_common()],
        "issues_total": len(issues), "issues": [i._asdict() for i in issues[:20]],
    }


@app.command("list")
def list_(
    ctx: typer.Context,
    status: Annotated[list[Status] | None, typer.Option(help="Filtra por estado. Repetible.")] = None,
    all_: Annotated[bool, typer.Option("--all", help="Incluye cerrados y silenciados.")] = False,
    missing: Annotated[bool, typer.Option("--missing", help="Solo los ausentes del ultimo escaneo (por reverificar).")] = False,
    rule: Annotated[str | None, typer.Option(help="Regla, admite comodines.")] = None,
    host: Annotated[str | None, typer.Option(help="Host, admite comodines.")] = None,
    min_priority: Annotated[int, typer.Option(help="Prioridad minima (0-100).")] = 0,
    limit: Annotated[int, typer.Option(min=0, help="Maximo de filas; 0 = todas.")] = 0,
    grouped: Annotated[bool, typer.Option("--group", help="Una fila por regla.")] = False,
    format: Annotated[Format, typer.Option(help="Formato de salida.")] = Format.ndjson,
    pretty: Pretty = False,
    since: Annotated[datetime | None, typer.Option(formats=["%Y-%m-%d"], help="Solo lo nuevo o reaparecido desde esa fecha.")] = None,
    output: Output = None,
    fail_on: Annotated[int | None, typer.Option(help="Sale con codigo 2 si algo alcanza esta prioridad.")] = None,
) -> None:
    """Cola de trabajo, de mayor a menor prioridad."""
    if grouped and format in (Format.sarif, Format.jira) and not pretty:
        raise TriagebookError(f"--group no aplica al formato {format}")
    ws = Workspace(ctx.obj)
    with ws.store() as store:
        rows, hidden = ws.queue(store, now().date())
    if hidden:
        log.warning("hidden_out_of_scope", extra={"fields": {"count": hidden}})
    if not all_:
        wanted = set(status) if status else ACTIVE
        rows = [f for f in rows if f.status in wanted]
    rows = [f for f in _select(rows, rule, host) if f.priority >= min_priority and (f.missing_since or not missing)]
    if since:
        rows = [f for f in rows if f.first_seen >= since.replace(tzinfo=UTC)
                or (f.status is Status.regressed and f.status_at >= since.replace(tzinfo=UTC))]
    failed = fail_on is not None and any(f.priority >= fail_on for f in rows)
    out: list = group(rows) if grouped else rows
    _render(out[:limit] if limit else out, format, pretty, output)
    if failed:
        raise typer.Exit(2)


def _select(rows: list[Finding], rule: str | None, host: str | None) -> list[Finding]:
    return [f for f in rows if fnmatchcase(f.rule_id, rule or "*") and fnmatchcase(f.host, host or "*")]


def _render(rows: list, format: Format, pretty: bool, output: Path | None = None) -> None:
    if pretty:
        text = table_text(rows, output)
    elif format is Format.md:
        text = to_markdown(rows)
    elif format is Format.sarif:
        text = json.dumps(to_sarif(rows), indent=2)
    elif format is Format.jira:
        text = to_jira_csv(rows)
    elif format is Format.json:
        text = json.dumps([dump(r) for r in rows], indent=2)
    else:
        text = "\n".join(json.dumps(dump(r)) for r in rows)
    if output:
        output.write_text(text + "\n", encoding="utf-8", newline="\n")
    elif text:
        write(text)


@app.command()
def diff(
    ctx: typer.Context,
    start: Annotated[datetime, typer.Option("--from", formats=["%Y-%m-%d"], help="Estado al cierre de este dia (UTC)...")],
    end: Annotated[datetime | None, typer.Option("--to", formats=["%Y-%m-%d"], help="...contra este; por defecto, hoy.")] = None,
    format: Annotated[Format, typer.Option(help="Formato de salida.")] = Format.ndjson,
    pretty: Pretty = False,
    output: Output = None,
) -> None:
    """Que cambio entre dos fechas: sirve de base para el reporte semanal."""
    if format in (Format.sarif, Format.jira) and not pretty:
        raise TriagebookError(f"diff no aplica al formato {format}")
    first, last = start.date(), end.date() if end else now().date()
    if first > last:
        raise TriagebookError("--from es posterior a --to")
    ws = Workspace(ctx.obj)
    with ws.store() as store:
        before, after = store.states(first), store.states(last)
        findings, _ = ws.queue(store, last)
    rows = [
        {"priority": f.priority, "severity": f.severity.value, "before": before.get(f.id), "after": after.get(f.id),
         "id": f.id, "rule_id": f.rule_id, "matcher": f.matcher, "name": f.name, "host": f.host, "url": f.url}
        for f in findings if before.get(f.id) != after.get(f.id)
    ]
    _render(rows, format, pretty, output)


@app.command()
def show(ctx: typer.Context, id: Annotated[str, typer.Argument(help="Id o prefijo.")], pretty: Pretty = False) -> None:
    """Detalle de un hallazgo con todo su historial."""
    ws = Workspace(ctx.obj)
    with ws.store() as store:
        stored = store.get(id)
        f = ws.view(stored, now().date())
        if f is None:
            raise TriagebookError(f"{stored.id} pertenece a un host que ya no esta en scope.yaml")
        emit(dump(f) | {"history": store.events(f.id)}, indent=2 if pretty else None)


@app.command()
def mark(
    ctx: typer.Context,
    status: Annotated[Status, typer.Option(help="Nuevo estado.")],
    reason: Annotated[str, typer.Option(help="Por que. Queda en la bitacora.")],
    ids: Annotated[list[str] | None, typer.Argument(help="Uno o mas ids o prefijos.")] = None,
    rule: Annotated[str | None, typer.Option(help="En lote: regla, admite comodines.")] = None,
    host: Annotated[str | None, typer.Option(help="En lote: host, admite comodines.")] = None,
    until: Annotated[datetime | None, typer.Option(formats=["%Y-%m-%d"], help="Vencimiento; obligatorio con accepted.")] = None,
    yes: Annotated[bool, typer.Option("--yes", help="Aplica el cambio en lote; sin esto solo muestra que haria.")] = False,
) -> None:
    """Decide sobre hallazgos: por id, o en lote con --rule/--host."""
    bulk = bool(rule or host)
    if bulk == bool(ids):
        raise TriagebookError("Indica ids o bien --rule/--host, no ambos")
    ws = Workspace(ctx.obj)
    with ws.store() as store:
        if bulk:
            rows, _ = ws.queue(store, now().date())
            targets = [f.id for f in _select(rows, rule, host) if f.status in ACTIVE]
        else:
            targets = [store.get(i).id for i in ids or []]
        dry_run = bulk and not yes
        changed = 0
        if not dry_run:
            changed = sum(store.mark(t, status, reason, until=until.date() if until else None, now=now()) for t in targets)
        emit({"dry_run": dry_run, "status": status, "changed": changed, "ids": targets})


@app.command()
def note(ctx: typer.Context, id: str, text: str) -> None:
    """Anota contexto en un hallazgo sin cambiar su estado."""
    with Workspace(ctx.obj).store() as store:
        emit({"id": store.note(id, text, now=now()), "noted": True})


@app.command()
def audit(ctx: typer.Context) -> None:
    """Bitacora completa: quien hizo que, sobre que y cuando."""
    with Workspace(ctx.obj).store() as store:
        for event in store.events():
            emit(event)


@app.command()
def demo(
    pretty: Pretty = False,
    format: Annotated[Format, typer.Option(help="Formato de salida.")] = Format.ndjson,
    output: Output = None,
) -> None:
    """Simula dos semanas de pentest con datos ficticios. No deja archivos."""
    data = files("triagebook") / "data"
    week = [datetime(2026, 1, 5, 18, tzinfo=UTC), datetime(2026, 1, 12, 18, tzinfo=UTC)]
    with TemporaryDirectory() as tmp:
        (Path(tmp) / "scope.yaml").write_text((data / "scope.yaml").read_text(encoding="utf-8"), encoding="utf-8")
        ws = Workspace(Path(tmp))
        with ws.store(create=True) as store:
            for when, name in zip(week, ("week1.jsonl", "week2.jsonl"), strict=True):
                text = (data / name).read_text(encoding="utf-8")
                _ingest(ws, store, list(parse_nuclei(text, name)), None, {"file": name}, when)
                if when == week[0]:
                    for f in store.all():
                        if f.rule_id == "git-config":
                            store.mark(f.id, "fixed", "el cliente dice que lo corrigio", now=when)
                        elif f.rule_id == "generic-sqli-error":
                            store.mark(f.id, "false_positive", "pagina de error del WAF", now=when)
            rows, _ = ws.queue(store, date(2026, 1, 12))
    _render([f for f in rows if f.status in ACTIVE], format, pretty, output)


def run(argv: Sequence[str] | None = None) -> int:
    """Ejecuta la CLI y devuelve el codigo de salida, sin tracebacks en errores esperados."""
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter())
    logging.basicConfig(handlers=[handler], level=os.environ.get("TRIAGEBOOK_LOG_LEVEL", "INFO").upper(), force=True)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        result = app(args=None if argv is None else list(argv), prog_name="triagebook", standalone_mode=False)
        try:
            sys.stdout.flush()
        except OSError as e:
            discard_stdout(e)
        return result if isinstance(result, int) else 0
    except TyperException as e:  # Typer usaria 2, que aqui significa "hay hallazgos"
        message = e.format_message()
    except (TriagebookError, OSError, sqlite3.Error, ValueError) as e:
        message = str(e)
    except (typer.Abort, KeyboardInterrupt):
        message = "interrumpido"
    log.error("failed", extra={"fields": {"error": message}})
    return 1


def main() -> None:
    sys.exit(run())
