"""Name screening against the ACTIVE sanctions lists (Phase 13a).

WHAT IS SCREENED. A retail borrower is a natural person, so a customer is
screened against every INDIVIDUAL on the active lists, under every name the
list gives them (primary name and all aliases). Entities, vessels and
aircraft are loaded and kept but are not candidates for a person.

HOW. Names on both sides go through the same `normalise_name`. Candidates are
found by a consonant-skeleton key per token (MOHAMMED and MUHAMMAD both key
to MHMD), then scored:

    score = 2 * sum(best Jaro-Winkler per token, each list token used once)
            / (tokens in customer name + tokens in list name)

so a full-name match scores 1.0, a transposed or transliterated name scores
high, and sharing one common token with a long list name scores low.

WHAT A SCORE IS NOT: a verdict. At or above the configured threshold a list
entry becomes a POTENTIAL_MATCH and a KYC officer decides TRUE_MATCH or
FALSE_POSITIVE. Date of birth is reported as corroboration (MATCH /
MISMATCH / NOT_LISTED) for that officer; it never clears a match by itself.

NO LISTS LOADED is UNAVAILABLE, never CLEAR. A screening that ran against
nothing has established nothing.
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from datetime import date
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.models.kyc import SanctionsEntry, SanctionsList
from app.kyc import sanctions
from app.kyc.validation import normalise_name

ALGORITHM = "token-jaro-winkler/v1"


# --- similarity -----------------------------------------------------------------
def jaro_winkler(a: str, b: str) -> float:
    if a == b:
        return 1.0
    la, lb = len(a), len(b)
    if not la or not lb:
        return 0.0
    window = max(max(la, lb) // 2 - 1, 0)
    ma, mb = [False] * la, [False] * lb
    matches = 0
    for i, ch in enumerate(a):
        lo, hi = max(0, i - window), min(i + window + 1, lb)
        for j in range(lo, hi):
            if not mb[j] and b[j] == ch:
                ma[i] = mb[j] = True
                matches += 1
                break
    if not matches:
        return 0.0
    k = transpositions = 0
    for i in range(la):
        if ma[i]:
            while not mb[k]:
                k += 1
            if a[i] != b[k]:
                transpositions += 1
            k += 1
    m = float(matches)
    jaro = (m / la + m / lb + (m - transpositions / 2) / m) / 3
    prefix = 0
    for x, y in zip(a[:4], b[:4]):
        if x != y:
            break
        prefix += 1
    return jaro + prefix * 0.1 * (1 - jaro)


def name_score(query: list[str], candidate: list[str]) -> float:
    if not query or not candidate:
        return 0.0
    unused = list(candidate)
    total = 0.0
    for q in query:
        best, best_i = 0.0, -1
        for i, c in enumerate(unused):
            s = jaro_winkler(q, c)
            if s > best:
                best, best_i = s, i
        if best_i >= 0:
            total += best
            unused.pop(best_i)
    return round(2 * total / (len(query) + len(candidate)), 4)


def skeleton(token: str) -> str:
    """First letter plus the following consonants, repeats collapsed, 4 chars."""
    if not token:
        return ""
    rest = re.sub(r"[AEIOUYHW]", "", token[1:])
    rest = re.sub(r"(.)\1+", r"\1", rest)
    if rest and rest[0] == token[0]:
        rest = rest[1:]
    return (token[0] + rest)[:4]


# --- date-of-birth corroboration ---------------------------------------------------
def dob_assessment(dob: date, listed: list[dict[str, Any]]) -> str:
    usable = [d for d in listed if {"date", "year", "from_year"} & d.keys()]
    if not usable:
        return "NOT_LISTED"
    for d in usable:
        if "date" in d and d["date"] == dob.isoformat():
            return "MATCH"
        if "year" in d and "date" not in d:
            slack = 1 if d.get("approximate") else 0
            if abs(d["year"] - dob.year) <= slack:
                return "MATCH"
        if "from_year" in d and d["from_year"] <= dob.year <= d["to_year"]:
            return "MATCH"
    return "MISMATCH"


# --- the in-memory index over the ACTIVE lists ----------------------------------
@dataclass(frozen=True)
class _Name:
    entry_id: int
    name: str
    tokens: tuple[str, ...]


class _Index:
    def __init__(self, key: tuple[str, ...], lists: list[dict[str, Any]],
                 entries: dict[int, dict[str, Any]], names: list[_Name]) -> None:
        self.key, self.lists, self.entries, self.names = key, lists, entries, names
        self.blocks: dict[str, set[int]] = {}
        for i, n in enumerate(names):
            for t in n.tokens:
                if len(t) >= 2:
                    self.blocks.setdefault(skeleton(t), set()).add(i)


_lock = threading.Lock()
_index: _Index | None = None


async def _load_index(session: AsyncSession) -> _Index | None:
    global _index
    active: list[SanctionsList] = await sanctions.active_lists(session)
    if not active:
        return None
    key = tuple(sorted(str(r.id) for r in active))
    with _lock:
        if _index is not None and _index.key == key:
            return _index
    by_list = {r.id: r for r in active}
    rows = (await session.execute(select(
        SanctionsEntry.id, SanctionsEntry.list_id, SanctionsEntry.source_uid,
        SanctionsEntry.reference, SanctionsEntry.primary_name, SanctionsEntry.names,
        SanctionsEntry.dates_of_birth, SanctionsEntry.programs,
        SanctionsEntry.nationalities).where(
        SanctionsEntry.list_id.in_(list(by_list)),
        SanctionsEntry.entry_type == "Individual"))).all()
    entries: dict[int, dict[str, Any]] = {}
    names: list[_Name] = []
    for r in rows:
        src = by_list[r.list_id]
        entries[r.id] = {"entry_id": r.id, "source": src.source, "list_id": str(src.id),
                         "source_uid": r.source_uid, "reference": r.reference,
                         "primary_name": r.primary_name, "dates_of_birth": r.dates_of_birth,
                         "programs": r.programs, "nationalities": r.nationalities}
        for raw in r.names:
            norm = normalise_name(raw)
            if norm:
                names.append(_Name(r.id, raw, tuple(norm.split())))
    lists = [{"list_id": str(r.id), "source": r.source, "published": r.published,
              "sha256": r.sha256} for r in active]
    built = _Index(key, lists, entries, names)
    with _lock:
        _index = built
    return built


def forget_index() -> None:
    global _index
    with _lock:
        _index = None


@dataclass
class ScreeningResult:
    result: str
    lists: list[dict[str, Any]]
    matches: list[dict[str, Any]]
    threshold: str


async def screen(session: AsyncSession, *, full_name: str, date_of_birth: date) -> ScreeningResult:
    threshold = get_settings().sanctions_match_threshold
    described = f"{ALGORITHM} >= {threshold}"
    index = await _load_index(session)
    if index is None:
        return ScreeningResult("UNAVAILABLE", [], [], described)
    query = normalise_name(full_name).split()
    candidates: set[int] = set()
    for t in query:
        if len(t) >= 2:
            candidates |= index.blocks.get(skeleton(t), set())
    best: dict[int, tuple[float, str]] = {}
    for i in candidates:
        n = index.names[i]
        s = name_score(query, list(n.tokens))
        if s >= threshold and s > best.get(n.entry_id, (0.0, ""))[0]:
            best[n.entry_id] = (s, n.name)
    matches = []
    for entry_id, (s, matched_name) in sorted(best.items(), key=lambda kv: -kv[1][0]):
        e = index.entries[entry_id]
        matches.append({**e, "matched_name": matched_name, "score": s,
                        "dob_assessment": dob_assessment(date_of_birth, e["dates_of_birth"])})
    return ScreeningResult("POTENTIAL_MATCH" if matches else "CLEAR", index.lists,
                           matches[:25], described)
