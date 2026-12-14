"""Parser del XML de Burp Suite (Target > Issues > Report issues > XML)."""
import html
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from ipaddress import ip_address

from .models import ParseIssue, RawFinding, Severity
from .parsers import normalize_location


def parse_burp(text: str, name: str) -> Iterator[RawFinding | ParseIssue]:
    try:
        # Burp declara un DTD sin entidades. Si las hay, no es de Burp: evita XXE y bombas XML.
        if "<!ENTITY" in text.partition("<issues")[0]:
            raise ValueError("el XML declara entidades")
        root = ET.fromstring(text.encode(), parser=ET.XMLParser(encoding="utf-8"))
        if root.tag != "issues":
            raise ValueError(f"raiz inesperada <{root.tag}>")
        seen = _export_time(root.attrib["exportTime"])
    except (ET.ParseError, KeyError, ValueError, IndexError) as e:
        yield ParseIssue(name, f"no es un XML de Burp: {type(e).__name__}: {str(e)[:120]}")
        return
    for i, issue in enumerate(root.iter("issue"), 1):
        ref = f"{name}#{i}"
        try:
            finding = _issue(issue, ref, seen)
        except (KeyError, ValueError, TypeError, AttributeError) as e:
            yield ParseIssue(ref, f"{type(e).__name__}: {str(e)[:160]}")
            continue
        if finding:
            yield finding


# Siglas que escribe Java en `exportTime`, en horas respecto de UTC. IST se toma como India.
ZONES = {"UTC": 0, "GMT": 0, "Z": 0, "WET": 0, "WEST": 1, "BST": 1, "CET": 1, "CEST": 2, "EET": 2, "EEST": 3,
         "MSK": 3, "IST": 5.5, "ICT": 7, "WIB": 7, "SGT": 8, "CST": -6, "HKT": 8, "JST": 9, "KST": 9, "AEST": 10,
         "AEDT": 11, "NZST": 12, "NZDT": 13, "EST": -5, "EDT": -4, "CDT": -5, "MST": -7, "MDT": -6,
         "PST": -8, "PDT": -7, "COT": -5, "PET": -5, "ECT": -5, "VET": -4, "BOT": -4, "CLT": -4, "CLST": -3,
         "ART": -3, "BRT": -3, "UYT": -3}


def _export_time(value: str) -> datetime:
    """`Tue Jan 06 12:00:00 COT 2026`. Una sigla desconocida se toma como hora local."""
    _, month, day, clock, zone, year = value.split()
    when = datetime.strptime(f"{month} {day} {clock} {year}", "%b %d %H:%M:%S %Y")
    offset = re.fullmatch(r"GMT([+-])(\d\d):?(\d\d)", zone)
    if offset:
        sign = -1 if offset[1] == "-" else 1
        hours = sign * (int(offset[2]) + int(offset[3]) / 60)
    elif zone in ZONES:
        hours = ZONES[zone]
    else:
        return when.astimezone(UTC)
    return when.replace(tzinfo=timezone(timedelta(hours=hours))).astimezone(UTC)


def _issue(issue: ET.Element, ref: str, seen: datetime) -> RawFinding | None:
    def get(tag: str) -> str:
        return (issue.findtext(tag) or "").strip()

    severity = get("severity").lower()
    if severity == "false positive":
        return None
    severity = {"information": "info"}.get(severity, severity)
    kind, path = get("type"), get("path")
    if not kind:
        raise ValueError("falta <type>")
    host, url = normalize_location(f"{get('host').rstrip('/')}/{path.lstrip('/')}")
    try:
        ip = str(ip_address(issue.find("host").get("ip")))
    except ValueError:
        ip = None
    where = re.search(r"\[([^\[\]]+)\]$", get("location"))  # "/search [q parameter]"
    plain = re.sub(r"<[^>]+>", "", get("remediationBackground"))
    return RawFinding(
        source="burp", rule_id=f"burp:{kind}", name=get("name") or kind, host=host, ip=ip, url=url,
        severity=severity if severity in Severity.__members__ else Severity.unknown,
        matcher=where.group(1) if where else "",
        remediation=" ".join(html.unescape(plain).split()), ref=ref, seen_at=seen,
    )
