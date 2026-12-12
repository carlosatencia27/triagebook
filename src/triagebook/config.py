"""Carpeta de trabajo: alcance, configuracion y estado en un mismo lugar."""
import getpass
import json
import os
import tomllib
from datetime import date
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from .errors import TriagebookError
from .models import Finding
from .scope import load_scope
from .scoring import Weights, score
from .store import Store


class Config(BaseModel):
    """Contenido opcional de `triagebook.toml`."""

    model_config = ConfigDict(extra="forbid")

    kev_file: Path | None = None
    host_only: list[str] = []
    scoring: Weights = Weights()


def actor() -> str:
    try:
        return os.environ.get("TRIAGEBOOK_ACTOR") or getpass.getuser()
    except (OSError, KeyError, ImportError):  # p. ej. contenedor con UID sin nombre
        return "unknown"


class Workspace:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.scope = load_scope(root / "scope.yaml")
        self.config = self._config()
        self.kev = self._kev()

    def _config(self) -> Config:
        path = self.root / "triagebook.toml"
        if not path.exists():
            return Config()
        try:
            return Config.model_validate(tomllib.loads(path.read_text(encoding="utf-8")))
        except (tomllib.TOMLDecodeError, ValidationError, UnicodeDecodeError) as e:
            raise TriagebookError(f"{path} no es valido: {e}") from e

    def _kev(self) -> frozenset[str]:
        if not self.config.kev_file:
            return frozenset()
        path = self.root / self.config.kev_file
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return frozenset(v["cveID"].upper() for v in data["vulnerabilities"])
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            raise TriagebookError(f"No se pudo leer kev_file {path}: {e}") from e

    def store(self, *, create: bool = False) -> Store:
        """Sin `create`, consultar no deja archivos: si no hay base se usa una en memoria."""
        path = self.root / "triagebook.db"
        return Store(path if create or path.exists() else ":memory:", actor())

    def view(self, f: Finding, today: date) -> Finding | None:
        """Agrega prioridad y estado efectivo. None si el host ya no esta en alcance."""
        verdict = self.scope.check(f.host, f.ip)
        if not verdict.allowed:
            return None
        status = f.status_on(today)
        points, why = score(f, status=status, criticality=verdict.criticality, kev=self.kev, weights=self.config.scoring)
        if status is not f.status:
            why.append("acceptance_expired")
        return f.model_copy(update={"status": status, "criticality": verdict.criticality,
                                    "priority": points, "reasons": tuple(why)})

    def queue(self, store: Store, today: date) -> tuple[list[Finding], int]:
        """Cola ordenada por prioridad y cantidad de hallazgos ocultos por alcance."""
        viewed = [self.view(f, today) for f in store.all()]
        rows = sorted((f for f in viewed if f), key=lambda f: (-f.priority, f.rule_id, f.url))
        return rows, len(viewed) - len(rows)
