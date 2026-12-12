"""Tipos del dominio. `RawFinding` es el contrato que cumple cualquier parser."""
import hashlib
from collections.abc import Sequence
from datetime import date, datetime
from enum import StrEnum
from fnmatch import fnmatchcase
from typing import NamedTuple

from pydantic import BaseModel, ConfigDict


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"
    unknown = "unknown"


class Status(StrEnum):
    open = "open"
    confirmed = "confirmed"
    regressed = "regressed"
    false_positive = "false_positive"
    accepted = "accepted"
    fixed = "fixed"


ACTIVE = frozenset({Status.open, Status.confirmed, Status.regressed})


ARTIFACT = "artifact:"  # prefijo de host para lo que no es de red (imagenes, carpetas)


class ParseIssue(NamedTuple):
    """Registro que no se pudo interpretar; se informa sin abortar el resto."""

    ref: str
    error: str


class RawFinding(BaseModel):
    """Hallazgo normalizado. Nunca contiene request, response ni valores extraidos."""

    model_config = ConfigDict(frozen=True)

    source: str
    rule_id: str
    name: str
    severity: Severity
    url: str  # sin credenciales ni valores de query
    host: str
    ip: str | None = None
    matcher: str = ""
    cves: tuple[str, ...] = ()
    cvss: float | None = None
    epss: float | None = None
    remediation: str = ""
    references: tuple[str, ...] = ()
    ref: str  # "archivo:linea", para volver a la evidencia original
    seen_at: datetime


class Finding(RawFinding):
    """Hallazgo con estado acumulado entre escaneos."""

    id: str
    status: Status
    status_at: datetime
    status_until: date | None = None
    first_seen: datetime
    last_seen: datetime
    missing_since: datetime | None = None
    criticality: str = "normal"
    priority: int = 0
    reasons: tuple[str, ...] = ()

    def status_on(self, day: date) -> Status:
        """Estado efectivo: un riesgo aceptado vuelve a `open` cuando vence."""
        if self.status is Status.accepted and self.status_until and day > self.status_until:
            return Status.open
        return self.status


def fingerprint(f: RawFinding, host_only: Sequence[str] = ()) -> str:
    """Identidad estable entre escaneos.

    `host_only` son patrones de reglas cuya ruta cambia en cada corrida
    (p. ej. `{{randstr}}`); para esas se ignora la ruta.
    """
    where = f.url
    if any(fnmatchcase(f.rule_id, p) for p in host_only):
        scheme, sep, rest = where.rpartition("://")
        where = f.host if f.host.startswith(ARTIFACT) else scheme + sep + rest.split("/")[0]
    key = "\x1f".join((f.source, f.rule_id, f.matcher, where))
    return hashlib.sha256(key.encode()).hexdigest()[:16]
