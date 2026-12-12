"""Prioridad 0-100 explicable. Se calcula al leer: cambiar pesos no exige reingestar."""
from collections.abc import Set

from pydantic import BaseModel, ConfigDict, field_validator

from .models import RawFinding, Severity

SEVERITY = {"critical": 75, "high": 55, "medium": 35, "unknown": 20, "low": 15, "info": 3}
CRITICALITY = {"low": 0.7, "normal": 1.0, "high": 1.15, "critical": 1.3}


class Weights(BaseModel):
    model_config = ConfigDict(extra="forbid")

    severity: dict[Severity, int] = SEVERITY
    criticality: dict[str, float] = CRITICALITY
    epss: int = 15
    kev: int = 20
    confirmed: int = 5
    regressed: int = 5

    @field_validator("severity")
    @classmethod
    def _severity(cls, v: dict) -> dict:
        return SEVERITY | {str(k): n for k, n in v.items()}

    @field_validator("criticality")
    @classmethod
    def _criticality(cls, v: dict) -> dict:
        return CRITICALITY | v


def score(
    f: RawFinding,
    *,
    status: str = "open",
    criticality: str = "normal",
    kev: Set[str] = frozenset(),
    weights: Weights | None = None,
) -> tuple[int, list[str]]:
    """Devuelve la prioridad y el desglose de cada punto que la compone."""
    w = weights or Weights()
    total: float = w.severity[f.severity]
    why = [f"severity:{f.severity}={w.severity[f.severity]}"]
    if f.epss is not None and (pts := int(f.epss * w.epss + 0.5)):
        total += pts
        why.append(f"epss:{f.epss:.2f}=+{pts}")
    if kev.intersection(f.cves):
        total += w.kev
        why.append(f"kev=+{w.kev}")
    if status in ("confirmed", "regressed"):
        pts = getattr(w, status)
        total += pts
        why.append(f"status:{status}=+{pts}")
    factor = w.criticality[criticality]
    if factor != 1:
        total *= factor
        why.append(f"asset:{criticality}=x{factor:g}")
    return max(0, min(100, int(total + 0.5))), why
