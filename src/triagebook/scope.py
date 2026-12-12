"""Alcance autorizado del trabajo. Ante la duda, se rechaza."""
import re
from datetime import date
from fnmatch import fnmatchcase
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Annotated, Literal, NamedTuple

import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .errors import TriagebookError
from .models import ARTIFACT

HOST = re.compile(r"(\*\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*")


class Verdict(NamedTuple):
    allowed: bool
    reason: str = ""
    criticality: str = "normal"


def _pattern(value: str) -> str:
    """Valida y normaliza un patron: host exacto, `*.dominio`, IP, CIDR o `artifact:`."""
    value = value.strip()
    if value.startswith(ARTIFACT):
        if not value.removeprefix(ARTIFACT).strip("*/?"):
            raise ValueError("artifact: necesita un nombre")
        return value
    value = value.lower().rstrip(".")
    if "/" in value or ":" in value or re.fullmatch(r"[\d.]+", value):
        net = ip_network(value)  # estricto: rechaza 10.0.0.5/24
        if net.prefixlen == 0:
            raise ValueError("no se permite un CIDR que abarque todo Internet")
        return str(net)
    if not HOST.fullmatch(value):
        raise ValueError(f"patron invalido: {value!r} (use host, *.dominio, IP o CIDR)")
    return value


Pattern = Annotated[str, AfterValidator(_pattern)]


def _matches(pattern: str, host: str | None) -> bool:
    if not host or pattern.startswith(ARTIFACT) != host.startswith(ARTIFACT):
        return False
    if pattern.startswith(ARTIFACT):
        return fnmatchcase(host, pattern)
    if "/" in pattern:
        try:
            return ip_address(host) in ip_network(pattern)
        except ValueError:
            return False
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return host == pattern


class Asset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pattern: Pattern
    criticality: Literal["low", "normal", "high", "critical"] = "normal"


class Scope(BaseModel):
    """Contenido de `scope.yaml`. Una clave mal escrita es un error, no un silencio."""

    model_config = ConfigDict(extra="forbid")

    engagement: str
    authorized_by: str | None = None
    valid_from: date | None = None
    valid_until: date | None = None
    include: list[Asset] = Field(min_length=1)
    exclude: list[Pattern] = []

    @field_validator("include", mode="before")
    @classmethod
    def _short_form(cls, value: object) -> object:
        if isinstance(value, list):
            return [{"pattern": v} if isinstance(v, str) else v for v in value]
        return value

    @model_validator(mode="after")
    def _window(self) -> "Scope":
        if self.valid_from and self.valid_until and self.valid_from > self.valid_until:
            raise ValueError("valid_from es posterior a valid_until")
        return self

    def check(self, host: str, ip: str | None = None, on: date | None = None) -> Verdict:
        """Exclusiones primero; luego gana la primera regla de `include` que coincida."""
        if not host.startswith(ARTIFACT):
            host = host.lower().rstrip(".")
        if any(_matches(p, host) or _matches(p, ip) for p in self.exclude):
            return Verdict(False, "excluded")
        if on and ((self.valid_from and on < self.valid_from) or (self.valid_until and on > self.valid_until)):
            return Verdict(False, "outside_authorization_window")
        for asset in self.include:
            if _matches(asset.pattern, host) or _matches(asset.pattern, ip):
                return Verdict(True, criticality=asset.criticality)
        return Verdict(False, "not_in_scope")


def load_scope(path: Path) -> Scope:
    if not path.exists():
        raise TriagebookError(f"Falta {path}. Crealo con: triagebook init --engagement NOMBRE --include '*.dominio'")
    try:
        return Scope.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (yaml.YAMLError, ValidationError, UnicodeDecodeError) as e:
        raise TriagebookError(f"{path} no es valido: {e}") from e
