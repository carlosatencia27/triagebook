"""Estado persistente en un unico archivo SQLite."""
import json
import sqlite3
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from .errors import TriagebookError
from .models import ACTIVE, Finding, RawFinding, Status, fingerprint

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL,
  action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_target ON events(target);
"""
MARKABLE = frozenset(Status) - {Status.regressed}


@dataclass
class IngestResult:
    new: list[str] = field(default_factory=list)
    seen: list[str] = field(default_factory=list)
    regressed: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)


class Store:
    """Hallazgos y bitacora. Cada operacion es una transaccion."""

    def __init__(self, path: Path | str, actor: str) -> None:
        self.actor = actor
        self.db = sqlite3.connect(path, timeout=10)
        self.db.executescript(SCHEMA)

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *_: object) -> None:
        self.db.close()

    # --- lectura ---
    def all(self) -> list[Finding]:
        rows = self.db.execute("SELECT data FROM findings ORDER BY rowid")
        return [Finding.model_validate_json(d) for (d,) in rows]

    def get(self, prefix: str) -> Finding:
        """Busca por id o por un prefijo que no sea ambiguo, como hace git."""
        rows = self.db.execute(
            "SELECT data FROM findings WHERE substr(id, 1, ?) = ? LIMIT 2", (len(prefix), prefix)
        ).fetchall()
        if not rows:
            raise TriagebookError(f"No existe ningun hallazgo con id {prefix!r}")
        if len(rows) > 1:
            raise TriagebookError(f"El id {prefix!r} es ambiguo: escribe mas caracteres")
        return Finding.model_validate_json(rows[0][0])

    def events(self, target: str | None = None) -> list[dict]:
        rows = self.db.execute(
            "SELECT ts, actor, action, target, detail FROM events WHERE :t IS NULL OR target = :t ORDER BY seq",
            {"t": target},
        )
        return [
            {"ts": ts, "actor": actor, "action": action, "target": t, "detail": json.loads(d)}
            for ts, actor, action, t, d in rows
        ]

    def states(self, day: date) -> dict[str, str]:
        """Estado de cada hallazgo al terminar ese dia (UTC), segun la bitacora."""
        found: dict[str, tuple[str, str | None]] = {}
        for e in self.events():
            if e["ts"][:10] > day.isoformat():
                continue
            if e["action"] == "new":
                found[e["target"]] = (Status.open.value, None)
            elif e["action"] == "regressed":
                found[e["target"]] = (Status.regressed.value, None)
            elif e["action"] == "mark":
                found[e["target"]] = (e["detail"]["to"], e["detail"]["until"])
        return {fid: Status.open.value if until and day.isoformat() > until else status
                for fid, (status, until) in found.items()}

    # --- escritura ---
    def ingest(
        self,
        findings: Iterable[RawFinding],
        *,
        now: datetime,
        covered: Collection[str] | None = None,
        host_only: Sequence[str] = (),
        detail: dict | None = None,
    ) -> IngestResult:
        """Incorpora un escaneo. Repetirlo con los mismos datos no cambia nada.

        `covered` declara que hosts se escanearon por completo: solo asi la
        ausencia de un hallazgo significa algo, y aun entonces solo se marca.
        """
        items = list(findings)
        if covered is not None and not items:
            raise TriagebookError("Escaneo vacio: no se usa --covered, porque un escaneo fallido pareceria una remediacion")
        result, outcome = IngestResult(), {}
        with self.db:
            known = {f.id: f for f in self.all()}
            for item in items:
                fid = fingerprint(item, host_only)
                updated, what = self._merge(known.get(fid), item, fid)
                if updated != known.get(fid):
                    known[fid] = updated
                    self._save(updated)
                if what != "seen":
                    self._log(now, what, fid, {"ref": item.ref})
                if outcome.get(fid, "seen") == "seen":
                    outcome[fid] = what
            for fid, what in outcome.items():
                getattr(result, what).append(fid)
            if covered is not None:
                start = min(i.seen_at for i in items)
                for f in known.values():
                    if (
                        f.host in covered and f.id not in outcome and f.missing_since is None
                        and f.last_seen < start and f.status_on(now.date()) in ACTIVE
                    ):
                        self._save(f.model_copy(update={"missing_since": start}))
                        self._log(now, "missing", f.id, {"since": start.isoformat()})
                        result.missing.append(f.id)
            self._log(now, "ingest", "*", (detail or {}) | {k: len(v) for k, v in vars(result).items()})
        return result

    @staticmethod
    def _merge(old: Finding | None, item: RawFinding, fid: str) -> tuple[Finding, str]:
        data = dict(item)
        if old is None:
            return Finding(**data, id=fid, status=Status.open, status_at=item.seen_at,
                           first_seen=item.seen_at, last_seen=item.seen_at), "new"
        if item.seen_at <= old.last_seen:
            return old.model_copy(update={"first_seen": min(old.first_seen, item.seen_at)}), "seen"
        update = data | {"last_seen": item.seen_at, "missing_since": None}
        what = "seen"
        if old.status is Status.fixed and item.seen_at > old.status_at:
            update |= {"status": Status.regressed, "status_at": item.seen_at}
            what = "regressed"
        return old.model_copy(update=update), what

    def mark(self, fid: str, status: str, reason: str, *, now: datetime, until: date | None = None) -> bool:
        """Cambia el estado. Devuelve False si ya estaba asi."""
        new = Status(status)
        if new not in MARKABLE:
            raise TriagebookError(f"El estado {new} lo asigna la herramienta, no se puede marcar a mano")
        if (new is Status.accepted) != (until is not None):
            raise TriagebookError("--until es obligatorio con 'accepted' (todo riesgo aceptado vence) y solo aplica ahi")
        if not reason.strip():
            raise TriagebookError("--reason no puede estar vacio")
        f = self.get(fid)
        if (f.status, f.status_until) == (new, until):
            return False
        with self.db:
            self._save(f.model_copy(update={"status": new, "status_at": now, "status_until": until}))
            self._log(now, "mark", f.id, {"from": f.status, "to": new, "reason": reason,
                                          "until": until.isoformat() if until else None})
        return True

    def note(self, fid: str, text: str, *, now: datetime) -> str:
        f = self.get(fid)
        with self.db:
            self._log(now, "note", f.id, {"text": text})
        return f.id

    def _save(self, f: Finding) -> None:
        self.db.execute(
            "INSERT INTO findings(id, data) VALUES(?, ?) ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            (f.id, f.model_dump_json()),
        )

    def _log(self, now: datetime, action: str, target: str, detail: dict) -> None:
        self.db.execute(
            "INSERT INTO events(ts, actor, action, target, detail) VALUES(?, ?, ?, ?, ?)",
            (now.isoformat(), self.actor, action, target, json.dumps(detail)),
        )
