"""Official sanctions lists: download, parse, load (Phase 13a).

    UN   Security Council Consolidated List   scsanctions.un.org (XML)
    OFAC Specially Designated Nationals list  sanctionslistservice.ofac.treas.gov (XML)

Both are public and published by the authority that maintains them. Nothing
here is bundled or invented: a list exists in this system only because it was
downloaded, and its row records the URL, the publisher's own publication
stamp, and the SHA-256 of the exact bytes received.

A load is refused, not partially applied, when:
  * the download is not XML, is over the size cap, or carries a DOCTYPE /
    ENTITY declaration (neither official list uses one; refusing them closes
    entity-expansion attacks on the parser);
  * OFAC's own Record_Count disagrees with the entries parsed -- a truncated or
    altered file is detected rather than screened against.

Each refresh SUPERSEDES the previous download of that source in the same
transaction. Superseded rows are kept, because past screenings cite them.
"""
from __future__ import annotations

import hashlib
import io
import re
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterator

import httpx
from sqlalchemy import insert, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.errors import ValidationError
from app.core.logging import get_logger
from app.db.models.kyc import SanctionsEntry, SanctionsList

log = get_logger("kyc.sanctions")

UN, OFAC = "UN", "OFAC_SDN"
SOURCES = (UN, OFAC)
OFAC_NS = "{https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/XML}"
_MONTHS = {m: i for i, m in enumerate(
    ("JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"), 1)}


class SanctionsListError(ValidationError):
    """A downloaded list was refused. Nothing was loaded."""


@dataclass
class ParsedEntry:
    source_uid: str
    entry_type: str
    primary_name: str
    names: list[str]
    reference: str | None = None
    dates_of_birth: list[dict[str, Any]] = field(default_factory=list)
    programs: list[str] = field(default_factory=list)
    nationalities: list[str] = field(default_factory=list)


@dataclass
class ParsedList:
    source: str
    published: str
    stated_count: int | None
    entries: list[ParsedEntry]

    @property
    def individual_count(self) -> int:
        return sum(1 for e in self.entries if e.entry_type == "Individual")


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
def _refuse_unsafe(content: bytes) -> None:
    head = content[:4096].lstrip()
    if not head.startswith(b"<?xml") and not head.startswith(b"<"):
        raise SanctionsListError("Downloaded list is not XML")
    if b"<!DOCTYPE" in content or b"<!ENTITY" in content:
        raise SanctionsListError("Downloaded list carries a DOCTYPE/ENTITY declaration; refused")


def _text(node: ET.Element | None) -> str:
    return (node.text or "").strip() if node is not None else ""


def _join(*parts: str) -> str:
    return re.sub(r"\s+", " ", " ".join(p for p in parts if p)).strip()


def parse_dob_text(value: str) -> dict[str, Any]:
    """OFAC writes dates of birth as free text: '10 Dec 1948', 'Dec 1948',
    '1948', 'circa 1948', '1946 to 1948'. Unrecognised text is kept verbatim,
    never guessed at."""
    v = value.strip()
    m = re.fullmatch(r"(\d{1,2}) ([A-Za-z]{3}) (\d{4})", v)
    if m and m.group(2).upper() in _MONTHS:
        return {"date": f"{m.group(3)}-{_MONTHS[m.group(2).upper()]:02d}-{int(m.group(1)):02d}"}
    m = re.fullmatch(r"([A-Za-z]{3}) (\d{4})", v)
    if m and m.group(1).upper() in _MONTHS:
        return {"year": int(m.group(2)), "month": _MONTHS[m.group(1).upper()]}
    m = re.fullmatch(r"(\d{4})", v)
    if m:
        return {"year": int(m.group(1))}
    m = re.fullmatch(r"circa (\d{4})", v, re.IGNORECASE)
    if m:
        return {"year": int(m.group(1)), "approximate": True}
    m = re.fullmatch(r"(\d{4}) to (\d{4})", v)
    if m:
        return {"from_year": int(m.group(1)), "to_year": int(m.group(2))}
    return _years_from_text(v)


def _years_from_text(v: str) -> dict[str, Any]:
    """Anything else ('circa 07 Jul 1966', '01 Jan 1961 to 31 Dec 1962',
    'Nov. 1973'): keep the publisher's text verbatim, plus the year or year
    range it states, so date-of-birth corroboration can still use it."""
    years = [int(y) for y in re.findall(r"\b(1[89]\d\d|20\d\d)\b", v)]
    if len(years) == 1:
        return {"year": years[0], "text": v}
    if len(years) == 2:
        return {"from_year": min(years), "to_year": max(years), "text": v}
    return {"text": v}


def _un_dob(node: ET.Element) -> dict[str, Any] | None:
    date_value, year = _text(node.find("DATE")), _text(node.find("YEAR"))
    lo, hi = _text(node.find("FROM_YEAR")), _text(node.find("TO_YEAR"))
    if date_value:
        return {"date": date_value[:10]}
    if year.isdigit():
        return {"year": int(year)}
    if lo.isdigit() and hi.isdigit():
        return {"from_year": int(lo), "to_year": int(hi)}
    note = _text(node.find("NOTE"))
    return _years_from_text(note) if note else None


def parse_un(content: bytes) -> ParsedList:
    _refuse_unsafe(content)
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise SanctionsListError(f"UN list is not well-formed XML: {exc}") from exc
    if root.tag != "CONSOLIDATED_LIST":
        raise SanctionsListError(f"Not the UN consolidated list (root <{root.tag}>)")
    published = root.get("dateGenerated") or ""
    if not published:
        raise SanctionsListError("UN list has no dateGenerated stamp")
    entries: list[ParsedEntry] = []
    for ind in root.iterfind("INDIVIDUALS/INDIVIDUAL"):
        primary = _join(*(_text(ind.find(t)) for t in
                          ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")))
        names = [primary] if primary else []
        for alias in ind.iterfind("INDIVIDUAL_ALIAS"):
            a = _text(alias.find("ALIAS_NAME"))
            if a and a not in names:
                names.append(a)
        original = _text(ind.find("NAME_ORIGINAL_SCRIPT"))
        if original and original not in names:
            names.append(original)
        dobs = [d for d in (_un_dob(n) for n in ind.iterfind("INDIVIDUAL_DATE_OF_BIRTH")) if d]
        entries.append(ParsedEntry(
            source_uid=_text(ind.find("DATAID")), entry_type="Individual",
            primary_name=primary or (names[0] if names else ""), names=names,
            reference=_text(ind.find("REFERENCE_NUMBER")) or None, dates_of_birth=dobs,
            programs=[p for p in [_text(ind.find("UN_LIST_TYPE"))] if p],
            nationalities=[_text(v) for v in ind.iterfind("NATIONALITY/VALUE") if _text(v)]))
    for ent in root.iterfind("ENTITIES/ENTITY"):
        primary = _text(ent.find("FIRST_NAME"))
        names = [primary] if primary else []
        for alias in ent.iterfind("ENTITY_ALIAS"):
            a = _text(alias.find("ALIAS_NAME"))
            if a and a not in names:
                names.append(a)
        entries.append(ParsedEntry(
            source_uid=_text(ent.find("DATAID")), entry_type="Entity",
            primary_name=primary or (names[0] if names else ""), names=names,
            reference=_text(ent.find("REFERENCE_NUMBER")) or None,
            programs=[p for p in [_text(ent.find("UN_LIST_TYPE"))] if p]))
    if not entries:
        raise SanctionsListError("UN list parsed to zero entries")
    return ParsedList(source=UN, published=published, stated_count=None, entries=entries)


def _ofac_iter(content: bytes) -> Iterator[tuple[str, ET.Element]]:
    for event, elem in ET.iterparse(io.BytesIO(content), events=("end",)):
        yield event, elem


def parse_ofac(content: bytes) -> ParsedList:
    _refuse_unsafe(content)
    n = OFAC_NS
    published, stated = "", None
    entries: list[ParsedEntry] = []
    try:
        for _, elem in _ofac_iter(content):
            if elem.tag == f"{n}publshInformation":
                published = _text(elem.find(f"{n}Publish_Date"))
                count = _text(elem.find(f"{n}Record_Count"))
                stated = int(count) if count.isdigit() else None
                elem.clear()
            elif elem.tag == f"{n}sdnEntry":
                primary = _join(_text(elem.find(f"{n}firstName")), _text(elem.find(f"{n}lastName")))
                names = [primary] if primary else []
                for aka in elem.iterfind(f"{n}akaList/{n}aka"):
                    a = _join(_text(aka.find(f"{n}firstName")), _text(aka.find(f"{n}lastName")))
                    if a and a not in names:
                        names.append(a)
                entries.append(ParsedEntry(
                    source_uid=_text(elem.find(f"{n}uid")),
                    entry_type=_text(elem.find(f"{n}sdnType")) or "Unknown",
                    primary_name=primary, names=names,
                    dates_of_birth=[parse_dob_text(_text(d)) for d in elem.iterfind(
                        f"{n}dateOfBirthList/{n}dateOfBirthItem/{n}dateOfBirth") if _text(d)],
                    programs=[_text(p) for p in elem.iterfind(f"{n}programList/{n}program")
                              if _text(p)],
                    nationalities=[_text(c) for c in elem.iterfind(
                        f"{n}nationalityList/{n}nationality/{n}country") if _text(c)]))
                elem.clear()
    except ET.ParseError as exc:
        raise SanctionsListError(f"OFAC list is not well-formed XML: {exc}") from exc
    if not published:
        raise SanctionsListError("Not the OFAC SDN list (no publshInformation/Publish_Date)")
    if stated is None:
        raise SanctionsListError("OFAC list states no Record_Count; refused")
    if stated != len(entries):
        raise SanctionsListError(
            f"OFAC list states {stated} records but {len(entries)} were parsed; "
            f"the file is truncated or altered and was not loaded")
    return ParsedList(source=OFAC, published=published, stated_count=stated, entries=entries)


PARSERS = {UN: parse_un, OFAC: parse_ofac}


# ---------------------------------------------------------------------------
# Download and load
# ---------------------------------------------------------------------------
def source_url(source: str) -> str:
    s = get_settings()
    return {UN: s.sanctions_un_url, OFAC: s.sanctions_ofac_url}[source]


async def download(source: str) -> bytes:
    s = get_settings()
    url = source_url(source)
    try:
        async with httpx.AsyncClient(follow_redirects=True,
                                     timeout=s.sanctions_fetch_timeout_seconds,
                                     headers={"User-Agent": "sanctions-list-fetch/1.0"}) as client:
            async with client.stream("GET", url) as response:
                if response.status_code != 200:
                    raise SanctionsListError(
                        f"{source} download failed: HTTP {response.status_code} from {url}")
                buf = bytearray()
                async for chunk in response.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > s.sanctions_max_bytes:
                        raise SanctionsListError(f"{source} download exceeds the size cap")
                return bytes(buf)
    except httpx.HTTPError as exc:
        raise SanctionsListError(f"{source} download failed: {exc.__class__.__name__}: {exc}") from exc


async def load(session: AsyncSession, *, source: str, url: str, content: bytes,
               fetched_by: str) -> dict[str, Any]:
    """Parse then store in the caller's transaction, superseding the previous
    ACTIVE download of this source. Parsing happens first, so a refused file
    changes nothing."""
    parsed = PARSERS[source](content)
    now = datetime.now(timezone.utc)
    await session.execute(update(SanctionsList).where(
        SanctionsList.source == source, SanctionsList.status == "ACTIVE").values(
        status="SUPERSEDED"))
    row = SanctionsList(
        id=uuid.uuid4(), source=source, url=url, published=parsed.published,
        sha256=hashlib.sha256(content).hexdigest(), size_bytes=len(content),
        record_count=len(parsed.entries), individual_count=parsed.individual_count,
        fetched_at=now, fetched_by=fetched_by, status="ACTIVE")
    session.add(row)
    await session.flush()
    batch: list[dict[str, Any]] = []
    for e in parsed.entries:
        batch.append({"list_id": row.id, "source_uid": e.source_uid[:32],
                      "reference": (e.reference or None) and e.reference[:64],
                      "entry_type": e.entry_type[:16], "primary_name": e.primary_name[:512],
                      "names": e.names, "dates_of_birth": e.dates_of_birth,
                      "programs": e.programs, "nationalities": e.nationalities})
        if len(batch) >= 2000:
            await session.execute(insert(SanctionsEntry), batch)
            batch = []
    if batch:
        await session.execute(insert(SanctionsEntry), batch)
    log.info("sanctions_list_loaded", source=source, published=parsed.published,
             records=len(parsed.entries), sha256=row.sha256)
    return list_dict(row)


def list_dict(row: SanctionsList) -> dict[str, Any]:
    return {"list_id": str(row.id), "source": row.source, "url": row.url,
            "published": row.published, "sha256": row.sha256, "size_bytes": row.size_bytes,
            "record_count": row.record_count, "individual_count": row.individual_count,
            "fetched_at": row.fetched_at.isoformat(), "fetched_by": row.fetched_by,
            "status": row.status}


async def active_lists(session: AsyncSession) -> list[SanctionsList]:
    return list((await session.execute(select(SanctionsList).where(
        SanctionsList.status == "ACTIVE").order_by(SanctionsList.source))).scalars())


async def all_lists(session: AsyncSession, *, limit: int = 50) -> list[dict[str, Any]]:
    rows = (await session.execute(select(SanctionsList).order_by(
        SanctionsList.fetched_at.desc()).limit(limit))).scalars()
    return [list_dict(r) for r in rows]
