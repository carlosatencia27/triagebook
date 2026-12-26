# triagebook

[![ci](https://github.com/carlosatencia27/triagebook/actions/workflows/ci.yml/badge.svg)](https://github.com/carlosatencia27/triagebook/actions/workflows/ci.yml)

> **In English:** a triage memory for long penetration tests. It imports Nuclei, Trivy and Burp findings, remembers every decision across rescans and keeps one prioritized queue. Offline Python CLI backed by a single SQLite file.

Memoria y priorización para hallazgos de [Nuclei](https://github.com/projectdiscovery/nuclei), Trivy y Burp en trabajos largos.
Offline, un archivo SQLite, sin servidor.

Cada reescaneo de Nuclei vuelve a mostrar lo mismo: el falso positivo de ayer, lo ya reportado, lo que el cliente
"ya corrigió". `triagebook` recuerda cada decisión y deja una sola cola ordenada.

## Instalar (Python 3.11+)

```bash
pipx install git+https://github.com/carlosatencia27/triagebook   # todavía no está en PyPI
triagebook demo --pretty

# o con Docker
docker build -t triagebook https://github.com/carlosatencia27/triagebook.git
docker run --rm -v "$PWD:/work" triagebook list --pretty
```

## Usar

```bash
triagebook init --engagement acme --include '*.acme.example' --include 203.0.113.0/24 --exclude vpn.acme.example
nuclei -l targets.txt -jsonl -o day1.jsonl      # lo corres tú; triagebook nunca escanea
triagebook ingest day1.jsonl
triagebook list --pretty                        # qué atacar primero
triagebook list --group --pretty                # una fila por regla

triagebook mark 3f9a --status false_positive --reason "página del WAF"
triagebook mark 81bc --status accepted --until 2026-06-30 --reason "legacy, ticket 42"
triagebook mark --rule missing-hsts --status false_positive --reason "lo pone el CDN"         # vista previa
triagebook mark --rule missing-hsts --status false_positive --reason "lo pone el CDN" --yes   # aplica
triagebook note 3f9a "falta probar con usuario B"
triagebook show 3f9a --pretty                   # detalle, historial y archivo:línea de la evidencia

triagebook ingest day8.jsonl --covered targets.txt
triagebook list --missing                       # ya no aparecen: reverificar
triagebook list --format md -o cola.md          # en PowerShell usa -o, no `>` (escribe UTF-16)
triagebook list --since 2026-01-12 --format jira -o jira.csv   # solo lo nuevo o reaparecido
triagebook diff --from 2026-01-05 --to 2026-01-12 --pretty     # qué cambió en la semana
```

Las plantillas con `{{randstr}}` se deduplican solas. Si otra ruta cambia en cada corrida, agrega la regla a `host_only`.

### Trivy y Burp

```bash
trivy image acme/app:1.4 -f json -o trivy.json
triagebook ingest trivy.json --parser trivy
triagebook ingest burp-issues.xml --parser burp   # Target > Issues > Report issues > XML
```

Trivy no tiene host. El hallazgo queda en `artifact:acme/app`, sin la etiqueta ni el digest, así que una imagen nueva
mantiene la misma identidad. Inclúyelo en `scope.yaml` con `artifact:acme/*`. De los secretos solo se guarda la regla,
nunca el valor. Para Burp se convierten las siglas de zona habituales (CEST, COT, IST como India, etc.); una desconocida se toma como hora local.
Probado con exportaciones reales de Burp de 2014 a 2021.

### Jira

`--format jira` produce un CSV para el importador de Jira. Cada fila lleva la etiqueta `triagebook-ID`, para que puedas
buscar repetidos antes de importar.

`--dir` va antes del subcomando (`triagebook --dir ./acme list`) o en `TRIAGEBOOK_DIR`.

### En CI

```yaml
- run: nuclei -l targets.txt -jsonl | triagebook ingest -
- run: triagebook list --format sarif -o triagebook.sarif   # validado con las reglas GHAS de sarif-multitool
- run: triagebook list --fail-on 80      # código 2 si algo llega a 80
```

Este repositorio sube el SARIF de la demo (datos ficticios) en cada push: se ve en Security > Code scanning.
GitHub code scanning está hecho para código fuente: cada URL aparece como una ruta ficticia (`host/ruta`).
No subas hallazgos de un cliente a un repositorio público.

`triagebook.db` debe persistir entre corridas (cache o artefacto). Es información confidencial del cliente.

| Código | Significado |
|---|---|
| 0 | Bien |
| 1 | Error, incluido un comando mal escrito |
| 2 | `--fail-on` encontró algo |

Datos por stdout (NDJSON por defecto), bitácora JSON por stderr.

## Estados

| Estado | Quién lo pone | Al reaparecer en un escaneo |
|---|---|---|
| `open` / `confirmed` | herramienta / tú | sigue igual |
| `false_positive` | tú | sigue silenciado |
| `accepted` | tú, con vencimiento | silenciado hasta que vence |
| `fixed` | tú | pasa a `regressed` |

**Que un hallazgo no aparezca no lo cierra.** Pudo fallar el escaneo, o usarse otras plantillas. Solo con `--covered` se
marca como ausente, y solo tú lo cierras. Usa `--covered` únicamente si corriste las mismas plantillas sobre todos esos hosts.

## Prioridad

`(severidad + EPSS + KEV + estado) × criticidad del activo`, con tope de 100. El campo `reasons` explica cada punto.
Los pesos son un punto de partida razonable, no un estándar: ajústalos en `triagebook.toml`.
Para KEV, descarga el [catálogo de CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) en JSON y define `kev_file`.

| Variable | Uso |
|---|---|
| `TRIAGEBOOK_DIR` | Carpeta de trabajo |
| `TRIAGEBOOK_ACTOR` | Nombre en la bitácora (por defecto, tu usuario) |
| `TRIAGEBOOK_LOG_LEVEL` | Nivel de bitácora |

## Agregar otro escáner

```python
# my_pkg/parser.py
def parse(text: str, name: str):
    for n, row in enumerate(text.splitlines(), 1):
        yield RawFinding(source="mytool", ref=f"{name}:{n}", ...)   # o ParseIssue(ref, error)
```
```toml
[project.entry-points."triagebook.parsers"]
mytool = "my_pkg.parser:parse"
```
Luego: `triagebook ingest out.txt --parser mytool`.

## Aviso legal

Usa esta herramienta solo con resultados de sistemas que tengas autorización escrita para evaluar. `triagebook` no escanea
ni contacta ningún sistema, por lo que no tiene modos activos. El alcance de `scope.yaml` evita que un hallazgo de un tercero
llegue a tu reporte, pero **no reemplaza** el control de alcance del escáner: ahí es donde sale el tráfico.

---

**Created By: Carlos Atencia**
