#!/usr/bin/env python3
"""Standalone verifier of the public forecast ledger.

    python verify.py <public_dir> [--records <dir>]

It needs Python 3.11 or later and nothing but the standard library. It reads the tree,
re-computes every hash and re-checks every rule from the files alone, prints a report and
exits with status 0 only when it found no error. It never writes and never connects to
anything.

What a clean run shows: the manifests form one unbroken hash chain per ledger, every
record file is exactly the record that was committed on its day, the published rules
(protocol files) were followed, and ``HEAD.json`` names the end of each chain. Any copy
of ``HEAD.json`` therefore pins every earlier manifest and every record.

What it cannot show: when a day was really committed. That rests on the external time
proof stored beside a manifest (``manifest.json.<kind>``) and on ``HEAD.json`` having been
public at the time. Days without such a proof are listed in the report. Only
OpenTimestamps proofs (``.ots``) over the bytes of the manifest are read, and only their
structure: whether a proof's attestation is true needs the Bitcoin chain, so confirm each
proof with ``ots verify``. A proof of any other kind is listed as not checked.

The file is deliberately self-contained: it has its own canonical JSON, Merkle tree,
blend rule, ISO-week and layout code, so that it can be read from top to bottom and
compared with the published method.

Layout of the tree::

    README.md, verify.py, HEAD.json
    protocol/<sha256>.json                          the pre-registered rules
    questions/<sha256>.json                         registration of an own question
    <ledger>/<YYYY>/<YYYY-MM-DD>/manifest.json      one commitment per ledger and UTC day
    <ledger>/<YYYY>/<YYYY-MM-DD>/manifest.json.<kind>   external time proof of that manifest
    Q/<YYYY>/<YYYY-MM-DD>/records/<leaf_hash>.json  records of ledger Q (own questions)
    withdrawn/M.json                                record files of ledger M that were withdrawn
    resolutions/<ledger>.json                       index of the resolutions in the manifests
    scores/<YYYY-MM-DD>.json                        score reports (outline, rules and chain head checked)

Records of ledger M (venue markets) are never part of this tree, and neither is a venue
price: no file of the tree, whatever its name, may hold one of the price fields this project
writes (a quote, a bid, ask, mid or last price, or a blend, gap, edge or cost computed
from one), also not with escaped key names or escaped into a string.
The records are served separately; give their directory with ``--records``. Both
arrangements are read::

    <dir>/M/<YYYY>/<YYYY-MM-DD>/<leaf_hash>.json
    <dir>/M/<YYYY-MM-DD>/<leaf_hash>.json           as the site serves them

A record of ledger M holds no price either. It names the SHA-256 of its price part, a file
``<leaf_hash>.price.json`` beside it with the quote and the published blend. A price part
that is there is checked in full. One that is not there is no error: the prices can be taken
down, and everything else about the record is checked without them.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
import re
import sys
import unicodedata
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import unquote

# --------------------------------------------------------------------------- formats

LEDGERS = ("M", "Q")
MANIFEST_NAME = "manifest.json"
HEAD_NAME = "HEAD.json"
README_NAME = "README.md"
VERIFIER_NAME = "verify.py"

PRICE_SUFFIX = ".price.json"  # the price part of a Ledger-M record, beside its record file

RECORD_SCHEMA = "fd-ledger/2"
PRICE_SCHEMA = "fd-ledger-price/1"
DAY_SCHEMA = "fd-ledger-day/1"
QUESTION_SCHEMA = "fd-question/1"  # an editor's question: origin "editor", selection rule "q-v1"
QUESTION_SCHEMA_V2 = "fd-question/2"  # states its origin and selection rule (a subscriber's question)
PROTOCOL_SCHEMA = "fd-protocol/1"

BP_ONE = 10_000  # probabilities and prices are integer basis points: 10000 bp = 100% = $1.00
MAX_SAFE_INT = 2**53 - 1
MAX_NAMED = 10  # at most so many records are named in one line of the report

MANIFEST_KEYS = frozenset({
    "committed_at", "day", "entries", "ledger", "missing", "n_leaves",
    "prev_manifest_sha256", "protocol_sha256", "resolutions", "root", "schema",
})
ENTRY_KEYS = frozenset({"leaf_hash", "question_id", "reveal", "scheduled_end"})
RESOLUTION_KEYS = frozenset({"correction", "disputed", "outcome_bp", "question_id", "resolved_at", "source", "status"})
RECORD_KEYS = frozenset({
    "abstain_reason", "baseline_bp", "blend_weight_bp", "category", "day", "estimated_at", "event_id",
    "fresh", "interval80_bp", "leak_flag", "ledger", "made_at", "model", "nonce", "p_ind_bp",
    "price_extreme", "price_sha256", "question_id", "question_text", "record_id", "registration_sha256",
    "research_sha256", "reveal", "rules_sha256", "scheduled_end", "schema", "selection_rule", "status",
})
# The price part of a Ledger-M record. Its nonce is its own: a quote takes few values, so without
# a secret part anyone could find a price that is not published from its hash, by trying them.
PRICE_KEYS = frozenset({"nonce", "p_blend_bp", "quote", "record_id", "schema"})
# A record's model: the provider, each stage's model and the effort its request sent, the prompts.
MODEL_KEYS = frozenset({
    "elicit_effort", "elicit_model", "pipeline_version", "prompt_sha256", "prompt_version", "provider",
    "research_effort", "research_model",
})
# The effort levels a request can send (core.models.EFFORT_LEVELS); a record's model names one per stage.
MODEL_EFFORTS = ("low", "medium", "high", "xhigh", "max")
QUOTE_KEYS = frozenset({"ask_bp", "bid_bp", "mid_bp", "observed_at", "source"})
QUESTION_KEYS = frozenset({
    "baseline_bp", "baseline_k", "baseline_n", "baseline_note", "category", "closes_at", "cluster",
    "criteria", "id", "opens_on", "resolves_on", "schema", "source_name", "source_url", "text", "void_if",
})
QUESTION_KEYS_V2 = QUESTION_KEYS | {"origin", "selection_rule"}
# The selection rule of each origin of an own question (core.models.SELECTION_RULE_OF_ORIGIN).
Q_SELECTION_RULE = "q-v1"
Q_USER_SELECTION_RULE = "q-user-v1"
SELECTION_RULE_OF_ORIGIN = {"editor": Q_SELECTION_RULE, "request": Q_USER_SELECTION_RULE}
# Prose fields of a registration, searched for venue slugs by their shape.
QUESTION_PROSE_KEYS = ("text", "criteria", "void_if", "source_name", "baseline_note")
WITHDRAWN_KEYS = frozenset({"reason", "withdrawn_at"})
# The outline of a score report (scores/<YYYY-MM-DD>.json); its numbers are not re-computed here.
SCORE_REPORT_KEYS = frozenset({"as_of_day", "coverage", "generated_at", "head", "method_version", "params", "slices"})
# The figures of a ledger-M score slice that are computed from the market price, with the
# value each must have in the tree: blank (core.views.PRICE_DERIVED_SCORE_FIELDS). With few
# records in a slice they give the price back (1 - sqrt(brier_reference) is the mid of one).
_BLANK_CI = {"value": None, "lo": None, "hi": None}
PRICE_DERIVED_SCORE_FIELDS: dict[str, Any] = {
    "brier_published": None,
    "brier_reference": None,
    "brier_reference_own": None,
    "brier_reference_independent": None,
    "bss_published": _BLANK_CI,
    "bss_own": _BLANK_CI,
    "bss_independent": _BLANK_CI,
    "alpha_independent": _BLANK_CI,
    "calibration_published": [],
}

CATEGORIES = frozenset({
    "politics", "elections", "geopolitics", "economics", "finance", "tech", "culture", "weather",
    "science", "crypto", "sports", "mentions", "other",
})
ABSTAIN_REASONS = frozenset({
    "refusal", "invalid_output", "empty_memo", "model_abstained", "leak", "error", "not_run",
})
REVEAL_POLICIES = frozenset({"immediate", "on_resolution"})
QUOTE_SOURCE = "polymarket"

HEX64 = re.compile(r"[0-9a-f]{64}")
PUBLIC_M_ID = re.compile(r"fd:[0-9a-f]{16}")  # random surrogate of a venue market or event
PUBLIC_Q_ID = re.compile(r"q:[a-z0-9]+(?:-[a-z0-9]+)*")
PUBLIC_Q_EVENT_ID = re.compile(r"q-event:[a-z0-9]+(?:-[a-z0-9]+)*")
ANCHOR_KIND = re.compile(r"[a-z0-9]{1,16}")
YEAR_NAME = re.compile(r"\d{4}")
DAY_TEXT = re.compile(r"\d{4}-\d{2}-\d{2}")
TIME_TEXT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
# Where a resolution came from: a venue state, or the editor with a short plain note.
VENUE_SOURCE = re.compile(r"venue:(?:resolved|delisted|unresolved)")
PLAIN_NOTE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._,()-]{0,119}")
LONG_TOKEN = re.compile(r"0x[0-9a-fA-F]{8,}|[A-Za-z0-9]{30,}")
# Venue identifiers (core.policy._VENUE_ID_RES): an internal id (the prefix pm or pm-event, a colon
# and the venue's id), a 0x-prefixed 64-hex condition id, a decimal token id of 50 or more digits
# (a run of exactly 64 digits is left alone: it can be a SHA-256 hash). Also searched for behind
# character references and percent-encoding.
VENUE_ID_PATTERNS = (
    re.compile(r"(?<![0-9a-z])pm(?:-event)?:[0-9a-z][0-9a-z_.:-]*", re.IGNORECASE),
    re.compile(r"(?<![0-9a-z])0x[0-9a-f]{64}(?![0-9a-f])", re.IGNORECASE),
    re.compile(r"(?<![0-9a-f.,_])(?:\d{50,63}|\d{65,})(?![0-9a-f])", re.IGNORECASE),
)
# The shape of a venue slug in prose: a lower-case token of four or more hyphen-joined parts,
# at least 16 characters long ("will-the-central-bank-cut-in-march"). Our own wording never
# needs one; ids, clusters and the source URL of a registration are not prose and are not searched.
SLUG_SHAPE = re.compile(r"(?<![A-Za-z0-9-])(?=[a-z0-9-]{16,}(?![A-Za-z0-9-]))[a-z0-9]+(?:-[a-z0-9]+){3,}(?![A-Za-z0-9-])")

# Fields that carry a venue price, or a number computed from one, wherever this project
# writes them: the quote in the price part of a Ledger-M record, its bid, ask, mid and last
# price, the published blend and the gaps, edges and costs measured against the market.
PRICE_FIELDS = frozenset({
    "quote", "bid_bp", "ask_bp", "mid_bp", "last_bp", "p_blend_bp",
    "gap_bp", "edge_bp", "edge_lo_bp", "edge_hi_bp", "cost_bp",
})
# The same fields as bytes in any file: the quote object, or a price field followed by a
# number. The pattern also matches pretty-printed JSON and JSON escaped into a string.
VENUE_PRICE = re.compile(
    rb'"quote\\*"\s*:\s*\{|"(?:bid|ask|mid|last|p_blend|gap|edge|edge_lo|edge_hi|cost)_bp\\*"\s*:\s*-?\d'
)

GIT_ENTRY_MISPLACED = (
    "only a directory .git and a plain file .gitignore belong to the repository; verify a plain clone or a copy"
)

# An OpenTimestamps proof (the file format of the OpenTimestamps client, version 1) starts
# with this header: magic bytes, the format version and the SHA-256 tag. The 32-byte
# digest of the stamped file follows, then a tree of operations whose leaves are
# attestations. This script reads that structure; whether an attestation is true can be
# checked only against the Bitcoin chain, with the OpenTimestamps client.
OTS_HEADER = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08"
OTS_ATTESTATIONS = {
    bytes.fromhex("0588960d73d71901"): "bitcoin",  # the digest is in the block header of a given height
    bytes.fromhex("83dfe30d2ef90c8e"): "pending",  # a calendar server's promise to put it there
    bytes.fromhex("06869a0d73d71b45"): "litecoin",
}
OTS_UNARY_OPS = frozenset({0x02, 0x03, 0x08, 0x67, 0xF2, 0xF3})  # sha1, ripemd160, sha256, keccak256, reverse, hexlify
OTS_BINARY_OPS = frozenset({0xF0, 0xF1})  # append and prepend, each followed by its argument
OTS_MAX_DEPTH = 256  # nesting limit of the OpenTimestamps client
ANCHOR_CHECK_COMMANDS = {"ots": "ots verify <day directory>/manifest.json.ots"}


# --------------------------------------------------------------------------- canonical JSON


class CanonicalError(ValueError):
    """The bytes are not canonical JSON."""


def _check_canonical_value(value: Any, path: str) -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise CanonicalError(f"{path}: integer outside the 53-bit safe range")
        return
    if isinstance(value, float):
        raise CanonicalError(f"{path}: floats are not allowed")
    if isinstance(value, str):
        if not unicodedata.is_normalized("NFC", value):
            raise CanonicalError(f"{path}: string is not NFC-normalised")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CanonicalError(f"{path}: string is not valid Unicode ({exc.reason})") from exc
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not key.isascii():
                raise CanonicalError(f"{path}: object keys must be ASCII strings, got {key!r}")
            _check_canonical_value(item, f"{path}.{key}")
        return
    if isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            _check_canonical_value(item, f"{path}[{i}]")
        return
    raise CanonicalError(f"{path}: unsupported type {type(value).__name__}")


def canonical_bytes(value: Any) -> bytes:
    """The one byte form of a JSON value that is hashed.

    Objects with ASCII keys sorted by code point, no whitespace, strings in NFC written as
    UTF-8 with the minimal JSON escapes, integers in plain decimal, no floats.
    """
    _check_canonical_value(value, "$")
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return text.encode("utf-8")


def parse_canonical(raw: bytes) -> Any:
    """Parse bytes that must be canonical JSON; raise ``CanonicalError`` when they are not.

    Rejects duplicate keys and floats while parsing, then re-encodes the value and compares
    the bytes, which catches every other deviation (key order, whitespace, escapes).
    """

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise CanonicalError(f"duplicate key {key!r}")
            obj[key] = value
        return obj

    def reject_float(text: str) -> Any:
        raise CanonicalError(f"float or non-finite number {text!r} (only integers are allowed)")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CanonicalError("not valid UTF-8") from exc
    try:
        value = json.loads(text, object_pairs_hook=reject_duplicates, parse_float=reject_float, parse_constant=reject_float)
    except CanonicalError:
        raise
    except RecursionError as exc:
        raise CanonicalError("not JSON this script can read: nested too deeply") from exc
    except ValueError as exc:
        raise CanonicalError(f"not JSON ({exc})") from exc
    try:
        again = canonical_bytes(value)
    except RecursionError as exc:  # parsed, but too deep to re-encode: no ledger file is nested like that
        raise CanonicalError("not JSON this script can read: nested too deeply") from exc
    if again != raw:
        raise CanonicalError("not in canonical form (key order, whitespace, escapes or number format)")
    return value


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------- Merkle tree (RFC 6962, section 2.1)

EMPTY_ROOT = hashlib.sha256(b"").hexdigest()


def leaf_hash(data: bytes) -> str:
    """Leaf hash of a record: SHA-256 of a zero byte followed by the record's bytes."""
    return hashlib.sha256(b"\x00" + data).hexdigest()


def node_hash(left: str, right: str) -> str:
    """Hash of an inner node: SHA-256 of a one byte followed by the two child hashes (raw bytes)."""
    return hashlib.sha256(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def merkle_root(leaf_hashes: Sequence[str]) -> str:
    """Root over the leaf hashes; the tree splits at the largest power of two below n."""
    n = len(leaf_hashes)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return leaf_hashes[0]
    k = 1 << ((n - 1).bit_length() - 1)
    return node_hash(merkle_root(leaf_hashes[:k]), merkle_root(leaf_hashes[k:]))


# --------------------------------------------------------------------------- blend rule


def blend_bp(p_ind_bp: int, mid_bp: int, weight_bp: int, market_band_bp: tuple[int, int], ind_clamp_bp: tuple[int, int]) -> int:
    """The published number of ledger M: our estimate blended with the market mid in log-odds.

    ``logit(blend) = w * logit(estimate) + (1 - w) * logit(mid)`` with ``w = weight_bp / 10000``.
    A mid outside ``market_band_bp`` is published unchanged; the estimate is clamped to
    ``ind_clamp_bp`` first; the result is rounded to a whole bp and lies between the two.
    """
    if weight_bp == 0 or mid_bp < market_band_bp[0] or mid_bp > market_band_bp[1]:
        return mid_bp
    estimate = max(ind_clamp_bp[0], min(ind_clamp_bp[1], p_ind_bp))
    w = weight_bp / BP_ONE

    def logit(bp: int) -> float:
        p = bp / BP_ONE
        return math.log(p / (1.0 - p))

    x = w * logit(estimate) + (1.0 - w) * logit(mid_bp)
    value = 1.0 / (1.0 + math.exp(-x)) if x >= 0 else math.exp(x) / (1.0 + math.exp(x))
    lo, hi = min(estimate, mid_bp), max(estimate, mid_bp)
    return max(lo, min(hi, int(round(value * BP_ONE))))


# --------------------------------------------------------------------------- dates, times, ids


def iso_week(day: date) -> str:
    """ISO-8601 week of a day, e.g. "2026-W53" for 2027-01-01."""
    year, week, _ = day.isocalendar()
    return f"{year:04d}-W{week:02d}"


def parse_day(value: Any) -> date | None:
    """A date written as YYYY-MM-DD, or None when the value is anything else."""
    if not isinstance(value, str) or not DAY_TEXT.fullmatch(value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def parse_time(value: Any) -> datetime | None:
    """A UTC time written as YYYY-MM-DDTHH:MM:SSZ, or None when the value is anything else."""
    if not isinstance(value, str) or not TIME_TEXT.fullmatch(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def is_public_id(ledger: str, value: Any) -> bool:
    """True for a public question id of that ledger: ``fd:<16 hex>`` (M) or ``q:<slug>`` (Q)."""
    pattern = PUBLIC_M_ID if ledger == "M" else PUBLIC_Q_ID
    return isinstance(value, str) and bool(pattern.fullmatch(value))


def is_hash(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64.fullmatch(value))


def is_bp(value: Any) -> bool:
    return type(value) is int and 0 <= value <= BP_ONE


def is_one_of(value: Any, allowed: frozenset[str]) -> bool:
    return isinstance(value, str) and value in allowed


def is_plain_note(value: Any) -> bool:
    """A short plain label: no URL, no identifier, nothing that could carry a venue's id."""
    return isinstance(value, str) and bool(PLAIN_NOTE.fullmatch(value)) and not LONG_TOKEN.search(value) and value == value.strip()


def is_resolution_source(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if VENUE_SOURCE.fullmatch(value):
        return True
    return value.startswith("editor:") and is_plain_note(value[len("editor:"):]) and not LONG_TOKEN.search(value)


# --------------------------------------------------------------------------- layout


def day_dir(root: Path, ledger: str, day: date) -> Path:
    return Path(root) / ledger / f"{day.year:04d}" / day.isoformat()


def manifest_path(public_dir: Path, ledger: str, day: date) -> Path:
    return day_dir(public_dir, ledger, day) / MANIFEST_NAME


def anchor_path(public_dir: Path, ledger: str, day: date, kind: str) -> Path:
    return day_dir(public_dir, ledger, day) / f"{MANIFEST_NAME}.{kind}"


def record_path(public_dir: Path, records_dir: Path | None, ledger: str, day: date, leaf: str) -> Path:
    """Record files of ledger Q are in the public tree; those of ledger M in the records directory."""
    if ledger == "M":
        if records_dir is None:
            raise ValueError("Ledger-M record files are not part of the public tree")
        return day_dir(records_dir, "M", day) / f"{leaf}.json"
    return day_dir(public_dir, ledger, day) / "records" / f"{leaf}.json"


def price_path(records_dir: Path, day: date, leaf: str) -> Path:
    """The price part of a Ledger-M record stands beside its record file."""
    return day_dir(records_dir, "M", day) / f"{leaf}{PRICE_SUFFIX}"


def protocol_path(public_dir: Path, sha256: str) -> Path:
    return Path(public_dir) / "protocol" / f"{sha256}.json"


def question_path(public_dir: Path, registration_sha256: str) -> Path:
    return Path(public_dir) / "questions" / f"{registration_sha256}.json"


def head_path(public_dir: Path) -> Path:
    return Path(public_dir) / HEAD_NAME


def withdrawn_path(public_dir: Path) -> Path:
    return Path(public_dir) / "withdrawn" / "M.json"


def resolutions_index_path(public_dir: Path, ledger: str) -> Path:
    return Path(public_dir) / "resolutions" / f"{ledger}.json"


def score_path(public_dir: Path, as_of_day: date) -> Path:
    return Path(public_dir) / "scores" / f"{as_of_day.isoformat()}.json"


# --------------------------------------------------------------------------- report


@dataclass
class VerifyReport:
    """Result of one verification. ``errors`` decides; everything else is information."""

    public_dir: str
    records_dir: str | None
    errors: list[str] = field(default_factory=list)
    # Rules that could not be checked from the files given (for example without --records).
    not_checked: list[str] = field(default_factory=list)
    manifests: dict[str, int] = field(default_factory=dict)  # ledger -> number of manifests
    records_checked: dict[str, int] = field(default_factory=dict)  # ledger -> record files read
    price_parts_checked: int = 0  # price files of ledger M read
    head: dict[str, dict[str, str]] = field(default_factory=dict)  # ledger -> end of its chain, from the manifests
    gap_days: dict[str, list[str]] = field(default_factory=dict)  # ledger -> days without a manifest inside its range
    # ledger -> days without a readable OpenTimestamps proof over their manifest
    unanchored_days: dict[str, list[str]] = field(default_factory=dict)
    # kind -> manifests with a readable proof over their bytes; present, not verified (that needs ``ots verify``)
    anchor_kinds: dict[str, int] = field(default_factory=dict)
    # ledger -> days whose proof has no Bitcoin attestation yet, only calendar promises
    pending_proof_days: dict[str, list[str]] = field(default_factory=dict)
    protocols: list[tuple[str, str, str]] = field(default_factory=list)  # (ledger, first day, protocol sha256)
    withdrawn_records: int = 0
    score_reports: int = 0
    corrections: list[tuple[str, str, str]] = field(default_factory=list)  # (ledger, day, question id)
    awaiting_resolution: list[tuple[str, str]] = field(default_factory=list)  # (question id, closes_at)
    lead_times_s: dict[str, int] = field(default_factory=dict)  # Ledger-Q question -> first manifest to closes_at

    @property
    def ok(self) -> bool:
        return not self.errors

    def render(self) -> str:
        """The report as plain text."""
        lines = [f"Ledger tree: {self.public_dir}"]
        lines.append(f"Ledger-M records: {self.records_dir or 'not given (use --records <dir>)'}")
        lines.append(f"Result: {'OK, no errors' if self.ok else f'FAILED, {len(self.errors)} error(s)'}")
        for title, items in (("Errors", self.errors), ("Not checked", self.not_checked)):
            if items:
                lines.append(f"\n{title}:")
                lines += [f"  - {item}" for item in items]
        for ledger in LEDGERS:
            count = self.manifests.get(ledger, 0)
            prices = f", {self.price_parts_checked} price file(s) checked" if ledger == "M" else ""
            lines.append(
                f"\nLedger {ledger}: {count} manifest(s), {self.records_checked.get(ledger, 0)} record file(s) checked{prices}"
            )
            if ledger in self.head:
                head = self.head[ledger]
                lines.append(f"  head: {head['day']} manifest {head['manifest_sha256']}")
            for first_day, sha in ((d, s) for led, d, s in self.protocols if led == ledger):
                lines.append(f"  protocol {sha} in force from {first_day}")
            if self.gap_days.get(ledger):
                lines.append(f"  days without a manifest (no forecast was committed): {', '.join(self.gap_days[ledger])}")
            if self.unanchored_days.get(ledger):
                lines.append(
                    "  days without an external time proof (their date is the operator's statement): "
                    + ", ".join(self.unanchored_days[ledger])
                )
                lines.append(f"  a time proof, where present, is checked with: {ANCHOR_CHECK_COMMANDS['ots']}")
            if self.pending_proof_days.get(ledger):
                lines.append(
                    "  days whose time proof has no Bitcoin attestation yet (only a calendar server's promise): "
                    + ", ".join(self.pending_proof_days[ledger])
                )
            for day, question_id in ((d, q) for led, d, q in self.corrections if led == ledger):
                lines.append(f"  correction of a resolution: {question_id} in the manifest of {day}")
        if self.anchor_kinds:
            lines.append(
                "\nExternal time proofs over the manifest bytes: present, NOT verified by this script. It reads their "
                "structure only and cannot check an attestation against the Bitcoin chain; anyone can write a file "
                "that looks like a proof. Until each is confirmed with the command below, treat its date as unverified."
            )
            for kind, count in sorted(self.anchor_kinds.items()):
                lines.append(f"  {kind}: {count} manifest(s); confirm each with: {ANCHOR_CHECK_COMMANDS[kind]}")
        lines.append(f"\nWithdrawn Ledger-M record files: {self.withdrawn_records}")
        if self.score_reports:
            lines.append(
                f"Score reports: {self.score_reports}. This script reads their form, their day and the chain they name. "
                'It does NOT compute their numbers: README.md, "How the scores are computed", says how to do that.'
            )
        if self.awaiting_resolution:
            lines.append("Ledger-Q questions closed, awaiting resolution:")
            lines += [f"  {question_id} (closed {closes_at})" for question_id, closes_at in self.awaiting_resolution]
        if self.lead_times_s:
            lines.append("Ledger-Q lead time from the first manifest to the close of the question:")
            lines += [f"  {question_id}: {seconds / 3600:.1f} h" for question_id, seconds in sorted(self.lead_times_s.items())]
        return "\n".join(lines)


# --------------------------------------------------------------------------- what is read from the tree


@dataclass
class _Protocol:
    """The rules of a protocol file that this script applies."""

    effective_from: date
    weight_bp: int
    market_band_bp: tuple[int, int]
    ind_clamp_bp: tuple[int, int]
    free_per_week: int
    free_set_rotation: int
    max_quote_lag_s: int
    max_quote_age_s: int
    extreme_band_bp: tuple[int, int]  # a record whose market mid lies outside it is not scored
    scoring: Any = None  # the protocol's "scoring" section: a score report's params must equal it
    q_rules: frozenset[str] = frozenset({Q_SELECTION_RULE})  # selection rules of ledger Q the protocol registers


@dataclass
class _Question:
    """The registration of an own question (ledger Q)."""

    id: str
    text: str
    baseline_bp: int
    opens_on: date
    closes_at: datetime
    cluster: Any  # compared with a record's event_id
    category: Any  # compared with a record's category
    resolves_on: Any  # compared with a record's scheduled_end
    origin: str = "editor"  # "editor" (fd-question/1) or as an fd-question/2 registration states
    selection_rule: str = Q_SELECTION_RULE  # compared with a record's selection_rule


@dataclass
class _Entry:
    question_id: str
    leaf_hash: str
    reveal: str
    scheduled_end: str


@dataclass
class _Manifest:
    ledger: str
    day: date
    where: str  # path relative to the public directory, for messages
    sha256: str  # hash of the file bytes: what the next manifest and HEAD refer to
    readable: bool = False  # the body passed the structural checks; the fields below are filled
    root: str | None = None
    prev_sha256: str | None = None
    has_prev_field: bool = False
    committed_at: datetime | None = None
    protocol_sha256: str | None = None
    protocol: _Protocol | None = None
    entries: list[_Entry] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    resolutions: list[dict[str, Any]] = field(default_factory=list)

    def listed(self) -> set[str]:
        """Every question the manifest speaks about: with a record, or rostered without one."""
        return {entry.question_id for entry in self.entries} | set(self.missing)


@dataclass
class _Tree:
    public_dir: Path
    records_dir: Path | None
    report: VerifyReport
    protocol_files: dict[str, Path] = field(default_factory=dict)  # name hash -> file
    question_files: dict[str, Path] = field(default_factory=dict)
    score_files: dict[str, Path] = field(default_factory=dict)  # day -> file
    score_params: dict[str, Any] = field(default_factory=dict)  # day -> "params" of a readable score report
    score_chain: dict[str, tuple[Any, Any]] = field(default_factory=dict)  # day -> ("head", "coverage") of it
    day_dirs: dict[str, dict[date, Path]] = field(default_factory=lambda: {ledger: {} for ledger in LEDGERS})
    anchor_files: dict[tuple[str, date], dict[str, Path]] = field(default_factory=dict)  # -> kind -> file
    anchored: set[tuple[str, date]] = field(default_factory=set)  # (ledger, day) with a time proof over its manifest
    record_files: dict[str, dict[tuple[date, str], Path]] = field(default_factory=lambda: {ledger: {} for ledger in LEDGERS})
    price_files: dict[tuple[date, str], Path] = field(default_factory=dict)  # ledger M: (day, leaf hash) -> price file
    protocols: dict[str, _Protocol] = field(default_factory=dict)
    questions: dict[str, _Question] = field(default_factory=dict)  # registration hash -> question
    question_by_id: dict[str, _Question] = field(default_factory=dict)
    # Ledger-Q question id -> its registration as named by a committed record. Only such a
    # registration is fixed by the hash chain; any other question file could be swapped.
    pinned: dict[str, _Question] = field(default_factory=dict)
    manifests: dict[str, list[_Manifest]] = field(default_factory=lambda: {ledger: [] for ledger in LEDGERS})
    resolved_on: dict[str, dict[str, date]] = field(default_factory=lambda: {ledger: {} for ledger in LEDGERS})
    withdrawn: set[str] = field(default_factory=set)  # leaf hashes listed in withdrawn/M.json
    leaves: dict[str, str] = field(default_factory=dict)  # leaf hash -> manifest that contains it
    nonces: dict[str, str] = field(default_factory=dict)  # nonce -> record file that used it

    def error(self, where: str, message: str) -> None:
        self.report.errors.append(f"{where}: {message}")

    def rel(self, path: Path) -> str:
        """Path for messages: relative to the public directory, or marked as a records path."""
        try:
            return path.relative_to(self.public_dir).as_posix()
        except ValueError:
            assert self.records_dir is not None
            return "records:" + path.relative_to(self.records_dir).as_posix()


# --------------------------------------------------------------------------- 1. layout


def _children(tree: _Tree, directory: Path) -> Iterator[Path]:
    """Entries of a directory in name order. A symbolic link is reported and skipped."""
    for entry in sorted(directory.iterdir(), key=lambda p: p.name):
        if entry.is_symlink():
            tree.error(tree.rel(entry), "symbolic link; the ledger consists of plain files and directories")
        else:
            yield entry


def _day_directories(tree: _Tree, ledger_dir: Path, *, flat_days: bool = False) -> Iterator[tuple[date, Path]]:
    """Yield (day, directory) for every ``<YYYY>/<YYYY-MM-DD>`` below a ledger directory; report the rest.

    With ``flat_days`` a day directory may also stand directly in the ledger directory,
    which is how the site serves the record files of ledger M (``M/<YYYY-MM-DD>/...``).
    """
    for year_dir in _children(tree, ledger_dir):
        if flat_days and year_dir.is_dir() and parse_day(year_dir.name):
            yield date.fromisoformat(year_dir.name), year_dir
            continue
        if not year_dir.is_dir() or not YEAR_NAME.fullmatch(year_dir.name):
            tree.error(tree.rel(year_dir), "not part of the ledger layout (expected a year directory)")
            continue
        for directory in _children(tree, year_dir):
            day = parse_day(directory.name)
            if not directory.is_dir() or day is None or f"{day.year:04d}" != year_dir.name:
                tree.error(tree.rel(directory), "not part of the ledger layout (expected a day directory of that year)")
                continue
            yield day, directory


def _hash_named_files(tree: _Tree, directory: Path, *, prices: dict[str, Path] | None = None) -> dict[str, Path]:
    """Files named ``<sha256>.json`` in a directory; anything else is reported.

    With ``prices`` (ledger M) a file ``<sha256>.price.json`` belongs there too and is put into it.
    """
    found: dict[str, Path] = {}
    for entry in _children(tree, directory):
        if entry.is_file() and entry.suffix == ".json" and HEX64.fullmatch(entry.stem):
            found[entry.stem] = entry
        elif prices is not None and entry.is_file() and _is_price_name(entry.name):
            prices[entry.name.removesuffix(PRICE_SUFFIX)] = entry
        else:
            expected = "<sha256>.json" if prices is None else f"<sha256>.json or <sha256>{PRICE_SUFFIX}"
            tree.error(tree.rel(entry), f"not part of the ledger layout (expected {expected})")
    return found


def _is_price_name(name: str) -> bool:
    return name.endswith(PRICE_SUFFIX) and HEX64.fullmatch(name.removesuffix(PRICE_SUFFIX)) is not None


def _scan_public_ledger(tree: _Tree, ledger: str, ledger_dir: Path) -> None:
    for day, directory in _day_directories(tree, ledger_dir):
        tree.day_dirs[ledger][day] = directory
        for entry in _children(tree, directory):
            name = entry.name
            if entry.is_file() and name == MANIFEST_NAME:
                continue
            kind = name[len(MANIFEST_NAME) + 1:] if name.startswith(MANIFEST_NAME + ".") else ""
            if entry.is_file() and ANCHOR_KIND.fullmatch(kind):
                tree.anchor_files.setdefault((ledger, day), {})[kind] = entry
            elif ledger == "Q" and entry.is_dir() and name == "records":
                for leaf, path in _hash_named_files(tree, entry).items():
                    tree.record_files["Q"][(day, leaf)] = path
            elif ledger == "M" and (
                name == "records" or _is_price_name(name) or (entry.suffix == ".json" and HEX64.fullmatch(entry.stem))
            ):
                tree.error(
                    tree.rel(entry),
                    "a Ledger-M record inside the public tree: these records and their prices are served separately, "
                    "so that they can be taken down, and must never be published here",
                )
            else:
                tree.error(tree.rel(entry), "not part of the ledger layout")


def _is_git_entry(entry: Path) -> bool:
    """The Git repository of a tree: a directory ``.git`` and a plain file ``.gitignore``, nothing else.

    A ``.git`` that is a file (a worktree or submodule pointer) or a ``.gitignore`` that is
    a directory could hold anything, so they are reported like any other unknown entry.
    """
    return (entry.name == ".git" and entry.is_dir()) or (entry.name == ".gitignore" and entry.is_file())


def _scan_public_dir(tree: _Tree) -> None:
    """Find every file of the tree. Whatever the layout does not name is an error."""
    for entry in _children(tree, tree.public_dir):
        name = entry.name
        if _is_git_entry(entry):
            continue  # the tree is a Git repository of its own; .gitignore is read by the venue-price scan
        if entry.is_file() and name in (README_NAME, VERIFIER_NAME, HEAD_NAME):
            continue
        if name in (".git", ".gitignore"):
            tree.error(tree.rel(entry), f"not part of the ledger layout ({GIT_ENTRY_MISPLACED})")
        elif entry.is_dir() and name == "protocol":
            tree.protocol_files = _hash_named_files(tree, entry)
        elif entry.is_dir() and name == "questions":
            tree.question_files = _hash_named_files(tree, entry)
        elif entry.is_dir() and name in LEDGERS:
            _scan_public_ledger(tree, name, entry)
        elif entry.is_dir() and name == "withdrawn":
            for child in _children(tree, entry):
                if not (child.is_file() and child.name == "M.json"):
                    tree.error(tree.rel(child), "not part of the ledger layout (only withdrawn/M.json exists)")
        elif entry.is_dir() and name == "resolutions":
            for child in _children(tree, entry):
                if not (child.is_file() and child.suffix == ".json" and child.stem in LEDGERS):
                    tree.error(tree.rel(child), "not part of the ledger layout (expected resolutions/<ledger>.json)")
        elif entry.is_dir() and name == "scores":
            for child in _children(tree, entry):
                if child.is_file() and child.suffix == ".json" and parse_day(child.stem):
                    tree.score_files[child.stem] = child
                else:
                    tree.error(tree.rel(child), "not part of the ledger layout (expected scores/<YYYY-MM-DD>.json)")
        else:
            tree.error(tree.rel(entry), "not part of the ledger layout")


def _scan_records_dir(tree: _Tree) -> None:
    """Find the Ledger-M record files, ``<records_dir>/M/<YYYY>/<YYYY-MM-DD>/<leaf_hash>.json``, and
    the price files beside them (``<leaf_hash>.price.json``)."""
    assert tree.records_dir is not None
    for entry in _children(tree, tree.records_dir):
        if _is_git_entry(entry):
            continue
        if not (entry.is_dir() and entry.name == "M"):
            message = GIT_ENTRY_MISPLACED if entry.name in (".git", ".gitignore") else "expected the directory M"
            tree.error(tree.rel(entry), f"not part of the records layout ({message})")
            continue
        for day, directory in _day_directories(tree, entry, flat_days=True):
            prices: dict[str, Path] = {}
            records = _hash_named_files(tree, directory, prices=prices)
            for kind, found, known in (("record", records, tree.record_files["M"]), ("price", prices, tree.price_files)):
                for leaf, path in found.items():
                    if (day, leaf) in known:
                        tree.error(tree.rel(path), f"the same {kind} file is present twice")
                    known[(day, leaf)] = path


def _public_files(tree: _Tree) -> Iterator[Path]:
    """Every plain file of the public tree except those inside the ``.git`` directory (symbolic links are reported elsewhere)."""
    pending = [tree.public_dir]
    while pending:
        directory = pending.pop()
        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            if entry.is_symlink() or (directory == tree.public_dir and entry.name == ".git" and entry.is_dir()):
                continue
            if entry.is_dir():
                pending.append(entry)
            elif entry.is_file():
                yield entry


def _holds_venue_price(path: Path, raw: bytes) -> bool:
    """True when the bytes hold a price field with a value (see ``PRICE_FIELDS``).

    Every file is searched as bytes. A JSON file is also decoded, so that a key written
    with escapes (``"\\u0071uote"``) or a record escaped into a string value is found too.
    """
    if VENUE_PRICE.search(raw):
        return True
    if path.suffix != ".json":
        return False
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False  # the file's own check reports that it is not readable JSON
    pending: list[Any] = [value]
    while pending:  # without recursion: the file may be nested deeper than Python's call stack
        item = pending.pop()
        if isinstance(item, dict):
            for key, child in item.items():
                if key in PRICE_FIELDS and child is not None:
                    return True
                pending += [key, child]
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, str) and VENUE_PRICE.search(item.encode("utf-8", "surrogatepass")):
            return True
    return False


def _check_no_venue_price(tree: _Tree) -> None:
    """No file of the public tree holds a venue price.

    The quotes of ledger M stand in the price files beside its records, outside the tree, so
    that they can be taken down.
    This reads every file, including the README, this script, ``.gitignore``, time proofs
    and score reports, and reports any of the fields in ``PRICE_FIELDS`` that has a value.
    A price written under another name, or in prose, is not something a script can find.
    """
    for path in _public_files(tree):
        if _holds_venue_price(path, path.read_bytes()):
            tree.error(
                tree.rel(path),
                "holds a venue price (a quote, a bid, ask, mid or last price, or a blend, gap, edge or cost "
                "computed from one); the public tree never holds one: Ledger-M records and their prices belong in the "
                "records directory",
            )


def _check_score_files(tree: _Tree) -> None:
    """``scores/<day>.json`` is a score report of that day: a JSON object with exactly the report's fields.

    The numbers themselves are recomputed by the scoring code, not here. A score report never
    contains a ledger record, and every ledger-M slice has the price-derived figures of
    ``PRICE_DERIVED_SCORE_FIELDS`` blank.
    """
    tree.report.score_reports = len(tree.score_files)
    for day, path in sorted(tree.score_files.items()):
        where = tree.rel(path)
        try:
            data = json.loads(path.read_bytes().decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            tree.error(where, "not a score report: the file is not readable JSON")
            continue
        if not isinstance(data, dict) or set(data) != SCORE_REPORT_KEYS:
            tree.error(where, f"not a score report: the fields must be exactly {', '.join(sorted(SCORE_REPORT_KEYS))}")
            continue
        if data["as_of_day"] != day:
            tree.error(where, f"the report is as of {data['as_of_day']!r}, not of the day in its file name")
        tree.score_params[day] = data["params"]
        tree.score_chain[day] = (data["head"], data["coverage"])
        slices = data["slices"] if isinstance(data["slices"], list) else []
        for index, score_slice in enumerate(slices):
            if not isinstance(score_slice, dict) or score_slice.get("ledger") != "M":
                continue
            filled = sorted(
                name for name, blank in PRICE_DERIVED_SCORE_FIELDS.items() if score_slice.get(name, blank) != blank
            )
            if filled:
                tree.error(
                    where,
                    f"slice {index} of ledger M holds {', '.join(filled)}: figures computed from the market price "
                    "are left out of the public tree",
                )
        pending: list[Any] = [data]
        while pending:  # without recursion: the file may be nested deeper than Python's call stack
            value = pending.pop()
            if isinstance(value, dict):
                if value.get("schema") in (RECORD_SCHEMA, PRICE_SCHEMA) or {"nonce", "record_id"} <= set(value):
                    tree.error(where, "contains a ledger record; a score report holds only aggregate numbers")
                    break
                pending.extend(value.values())
            elif isinstance(value, list):
                pending.extend(value)


# --------------------------------------------------------------------------- 2. protocol and question files


def _read_hash_named(tree: _Tree, name_hash: str, path: Path) -> Any:
    """Read a file whose name is the hash of its bytes; None (and an error) when it is not."""
    raw = path.read_bytes()
    if sha256_hex(raw) != name_hash:
        tree.error(tree.rel(path), "the SHA-256 of the file is not its name: the file was changed")
        return None
    try:
        return parse_canonical(raw)
    except CanonicalError as exc:
        tree.error(tree.rel(path), str(exc))
        return None


def _pair_of_bp(value: Any) -> tuple[int, int] | None:
    if isinstance(value, list) and len(value) == 2 and all(is_bp(v) for v in value) and value[0] <= value[1]:
        return value[0], value[1]
    return None


def _load_protocols(tree: _Tree) -> None:
    for name_hash, path in tree.protocol_files.items():
        data = _read_hash_named(tree, name_hash, path)
        if data is None:
            continue
        try:
            if data["schema"] != PROTOCOL_SCHEMA:
                raise ValueError(f"schema is not {PROTOCOL_SCHEMA}")
            effective_from = parse_day(data["effective_from"])
            market_band = _pair_of_bp(data["blend"]["market_band_bp"])
            ind_clamp = _pair_of_bp(data["blend"]["independent_clamp_bp"])
            extreme_band = _pair_of_bp([data["scoring"]["extreme_lo_bp"], data["scoring"]["extreme_hi_bp"]])
            numbers = {
                "blend.weight_bp": data["blend"]["weight_bp"],
                "forecast.free_per_week": data["forecast"]["free_per_week"],
                "forecast.free_set_rotation": data["forecast"]["free_set_rotation"],
                "ledger.max_quote_lag_s": data["ledger"]["max_quote_lag_s"],
                "ledger.max_quote_age_s": data["ledger"]["max_quote_age_s"],
            }
            bad = [name for name, value in numbers.items() if type(value) is not int or value < 0]
            if "forecast.free_set_rotation" not in bad and numbers["forecast.free_set_rotation"] < 1:
                bad.append("forecast.free_set_rotation")
            if (
                effective_from is None or market_band is None or ind_clamp is None or extreme_band is None or bad
                or not is_bp(numbers["blend.weight_bp"])
            ):
                raise ValueError("a rule this verifier applies is missing or malformed" + (f" ({', '.join(bad)})" if bad else ""))
            if min(*market_band, *ind_clamp) <= 0 or max(*market_band, *ind_clamp) >= BP_ONE:
                raise ValueError("the blend bands must lie strictly inside 0..10000")
        except (KeyError, TypeError, ValueError) as exc:
            tree.error(tree.rel(path), f"not a usable protocol file: {exc}")
            continue
        tree.protocols[name_hash] = _Protocol(
            effective_from=effective_from,
            weight_bp=numbers["blend.weight_bp"],
            market_band_bp=market_band,
            ind_clamp_bp=ind_clamp,
            free_per_week=numbers["forecast.free_per_week"],
            free_set_rotation=numbers["forecast.free_set_rotation"],
            max_quote_lag_s=numbers["ledger.max_quote_lag_s"],
            max_quote_age_s=numbers["ledger.max_quote_age_s"],
            extreme_band_bp=extreme_band,
            scoring=data.get("scoring"),
            q_rules=frozenset(
                rule for rule in (data.get("selection_rule_q"), data.get("selection_rule_q_user")) if isinstance(rule, str)
            ),
        )


def registration_origin_and_rule(data: dict[str, Any]) -> tuple[str | None, str | None]:
    """(origin, selection rule) of a question registration, or (None, None) when its schema and
    key set do not state a valid pair: fd-question/1 is an editor's question under rule q-v1;
    fd-question/2 names both, and the rule must be the one of the origin."""
    if data.get("schema") == QUESTION_SCHEMA and set(data) == QUESTION_KEYS:
        return "editor", Q_SELECTION_RULE
    if data.get("schema") == QUESTION_SCHEMA_V2 and set(data) == QUESTION_KEYS_V2:
        origin, rule = data["origin"], data["selection_rule"]
        if isinstance(origin, str) and SELECTION_RULE_OF_ORIGIN.get(origin) == rule:
            return origin, rule
    return None, None


def _strings(value: Any) -> Iterator[str]:
    """Every string of a JSON value, keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def venue_id_hits(text: str) -> list[str]:
    """The venue identifiers in ``text``, also behind character references or percent-encoding."""
    forms = [text]
    for decode in (html.unescape, unquote):
        decoded = decode(forms[-1])
        if decoded not in forms:
            forms.append(decoded)
    hits: list[str] = []
    for pattern in VENUE_ID_PATTERNS:
        for form in forms:
            m = pattern.search(form)
            if m:
                hits.append(m.group(0)[:80])
                break
    return hits


def registration_problems(data: dict[str, Any]) -> list[str]:
    """Why a question registration may not be public: a venue identifier in any field, or a
    venue slug's shape in its prose (SPEC section 1: no venue identifier in anything public)."""
    problems: list[str] = []
    for text in _strings(data):
        for hit in venue_id_hits(text):
            problems.append(f"holds a venue identifier ({hit!r}); no venue identifier may be public")
    for key in QUESTION_PROSE_KEYS:
        value = data.get(key)
        if isinstance(value, str):
            for form in dict.fromkeys((value, html.unescape(value), unquote(value))):
                m = SLUG_SHAPE.search(form)
                if m:
                    problems.append(f"{key} holds {m.group(0)!r}, shaped like a venue slug; no venue identifier may be public")
                    break
    return sorted(set(problems))


def _load_questions(tree: _Tree) -> None:
    for name_hash, path in tree.question_files.items():
        data = _read_hash_named(tree, name_hash, path)
        if data is None:
            continue
        where = tree.rel(path)
        if not isinstance(data, dict) or set(data) not in (QUESTION_KEYS, QUESTION_KEYS_V2):
            tree.error(where, "not a question registration: the key set differs from fd-question/1 and fd-question/2")
            continue
        origin, selection_rule = registration_origin_and_rule(data)
        if origin is None:
            tree.error(
                where,
                "not a question registration: fd-question/1 has no origin and selection rule; fd-question/2 states "
                f"one of {', '.join(f'{o}/{r}' for o, r in sorted(SELECTION_RULE_OF_ORIGIN.items()))}",
            )
            continue
        for problem in registration_problems(data):
            tree.error(where, problem)
        opens_on, closes_at = parse_day(data["opens_on"]), parse_time(data["closes_at"])
        if (
            not is_public_id("Q", data["id"])
            or not isinstance(data["text"], str)
            or not is_bp(data["baseline_bp"])
            or opens_on is None
            or closes_at is None
        ):
            tree.error(where, "not a question registration: schema, id, text, baseline_bp, opens_on or closes_at is malformed")
            continue
        question = _Question(
            data["id"], data["text"], data["baseline_bp"], opens_on, closes_at, data["cluster"], data["category"],
            data["resolves_on"], origin, selection_rule,
        )
        tree.questions[name_hash] = question
        if question.id in tree.question_by_id:
            tree.error(where, f"question {question.id} is registered twice with different content; a registration is never changed")
        else:
            tree.question_by_id[question.id] = question


def _load_withdrawn(tree: _Tree) -> None:
    """``withdrawn/M.json``: leaf hash -> {reason, withdrawn_at} of record files that were taken down."""
    path = withdrawn_path(tree.public_dir)
    if not path.is_file():
        return
    where = tree.rel(path)
    try:
        data = parse_canonical(path.read_bytes())
    except CanonicalError as exc:
        tree.error(where, str(exc))
        return
    if not isinstance(data, dict):
        tree.error(where, "must be an object: leaf hash -> {reason, withdrawn_at}")
        return
    for leaf, item in data.items():
        if (
            not is_hash(leaf)
            or not isinstance(item, dict)
            or set(item) != WITHDRAWN_KEYS
            or not is_plain_note(item["reason"])
            or parse_time(item["withdrawn_at"]) is None
        ):
            tree.error(where, f"malformed entry {leaf!r}: expected a leaf hash with a short plain reason and a UTC time")
        else:
            tree.withdrawn.add(leaf)
    tree.report.withdrawn_records = len(tree.withdrawn)


# --------------------------------------------------------------------------- 3. manifests and the hash chain


def _read_entries(tree: _Tree, manifest: _Manifest, raw_entries: Any) -> bool:
    """Check the entries of a manifest and keep them. Leaf i of the day's tree is entry i."""
    if not isinstance(raw_entries, list):
        tree.error(manifest.where, "entries must be a list")
        return False
    ok = True
    for i, item in enumerate(raw_entries):
        if (
            not isinstance(item, dict)
            or set(item) != ENTRY_KEYS
            or not is_hash(item["leaf_hash"])
            or not is_one_of(item["reveal"], REVEAL_POLICIES)
            or parse_day(item["scheduled_end"]) is None
            or not isinstance(item["question_id"], str)
        ):
            tree.error(manifest.where, f"entries[{i}] is malformed (keys: leaf_hash, question_id, reveal, scheduled_end)")
            ok = False
            continue
        if not is_public_id(manifest.ledger, item["question_id"]):
            tree.error(manifest.where, f"entries[{i}]: {item['question_id']!r} is not a public id of ledger {manifest.ledger}")
            ok = False
        manifest.entries.append(_Entry(item["question_id"], item["leaf_hash"], item["reveal"], item["scheduled_end"]))
    ids = [entry.question_id for entry in manifest.entries]
    if ids != sorted(set(ids)):
        tree.error(manifest.where, "entries are not sorted by question_id and unique")
        ok = False
    return ok


def _read_manifest(tree: _Tree, manifest: _Manifest, data: Any) -> None:
    """Structural checks of one manifest; on success the manifest is marked readable."""
    where, ledger, day = manifest.where, manifest.ledger, manifest.day
    if not isinstance(data, dict) or set(data) != MANIFEST_KEYS:
        tree.error(where, "the key set differs from fd-ledger-day/1")
        return
    prev = data["prev_manifest_sha256"]
    if prev is None or is_hash(prev):
        manifest.prev_sha256, manifest.has_prev_field = prev, True
    else:
        tree.error(where, "prev_manifest_sha256 must be a SHA-256 hash or null")
    ok = manifest.has_prev_field
    if data["schema"] != DAY_SCHEMA:
        tree.error(where, f"schema is not {DAY_SCHEMA}")
        ok = False
    if data["ledger"] != ledger or data["day"] != day.isoformat():
        tree.error(where, f"ledger and day ({data['ledger']!r}, {data['day']!r}) do not equal the path")
        ok = False
    manifest.committed_at = parse_time(data["committed_at"])
    if manifest.committed_at is None:
        tree.error(where, "committed_at is not a UTC time (YYYY-MM-DDTHH:MM:SSZ)")
        ok = False
    elif manifest.committed_at.date() != day:
        tree.error(where, f"committed_at {data['committed_at']} does not fall on the day {day.isoformat()}")
        ok = False

    ok = _read_entries(tree, manifest, data["entries"]) and ok
    if type(data["n_leaves"]) is not int or data["n_leaves"] != len(manifest.entries):
        tree.error(where, f"n_leaves is {data['n_leaves']!r} but there are {len(manifest.entries)} entries")
        ok = False
    if is_hash(data["root"]):
        manifest.root = data["root"]
        computed = merkle_root([entry.leaf_hash for entry in manifest.entries])
        if computed != manifest.root:
            tree.error(where, f"the Merkle root does not recompute: the entries give {computed}, the manifest says {manifest.root}")
            ok = False
    else:
        tree.error(where, "root is not a SHA-256 hash")
        ok = False

    missing = data["missing"]
    if not isinstance(missing, list) or not all(is_public_id(ledger, value) for value in missing):
        tree.error(where, f"missing must be a list of public ids of ledger {ledger}")
        ok = False
    else:
        manifest.missing = missing
        if missing != sorted(set(missing)) or set(missing) & {entry.question_id for entry in manifest.entries}:
            tree.error(where, "missing is not sorted, unique and disjoint from the entries")
            ok = False

    ok = _read_resolutions(tree, manifest, data["resolutions"]) and ok

    manifest.protocol_sha256 = data["protocol_sha256"] if is_hash(data["protocol_sha256"]) else None
    if manifest.protocol_sha256 is None:
        tree.error(where, "protocol_sha256 is not a SHA-256 hash")
        ok = False
    elif manifest.protocol_sha256 not in tree.protocol_files:
        tree.error(where, f"protocol_sha256 names protocol/{manifest.protocol_sha256}.json, which is not in the tree")
        ok = False
    else:
        manifest.protocol = tree.protocols.get(manifest.protocol_sha256)
        if manifest.protocol is None:
            tree.error(where, f"protocol/{manifest.protocol_sha256}.json could not be used (see its own error)")
            ok = False
        elif manifest.protocol.effective_from > day:
            tree.error(
                where,
                f"committed under a protocol that takes effect on {manifest.protocol.effective_from.isoformat()}, after this day",
            )
            ok = False
    manifest.readable = ok


def _read_resolutions(tree: _Tree, manifest: _Manifest, raw_resolutions: Any) -> bool:
    """Check the form of the resolutions chained in a manifest and keep the well-formed ones."""
    if not isinstance(raw_resolutions, list):
        tree.error(manifest.where, "resolutions must be a list")
        return False
    ok = True
    for i, item in enumerate(raw_resolutions):
        problem = None
        if not isinstance(item, dict) or set(item) != RESOLUTION_KEYS:
            problem = "the key set differs from that of a resolution"
        elif not is_public_id(manifest.ledger, item["question_id"]):
            problem = f"{item['question_id']!r} is not a public id of ledger {manifest.ledger}"
        elif item["status"] == "RESOLVED" and not is_bp(item["outcome_bp"]):
            problem = "RESOLVED needs an outcome within 0..10000"
        elif item["status"] == "VOID" and item["outcome_bp"] is not None:
            problem = "VOID carries no outcome"
        elif item["status"] not in ("RESOLVED", "VOID"):
            problem = f"unknown status {item['status']!r}"
        elif not is_resolution_source(item["source"]):
            problem = "source must be venue:resolved, venue:delisted, venue:unresolved or editor:<short plain note>"
        elif parse_time(item["resolved_at"]) is None:
            problem = "resolved_at is not a UTC time"
        elif type(item["disputed"]) is not bool or type(item["correction"]) is not bool:
            problem = "disputed and correction must be true or false"
        if problem:
            tree.error(manifest.where, f"resolutions[{i}]: {problem}")
            ok = False
        else:
            manifest.resolutions.append(item)
    ids = [item["question_id"] for item in manifest.resolutions]
    if ids != sorted(set(ids)):
        tree.error(manifest.where, "resolutions are not sorted by question_id and unique")
        ok = False
    return ok


def _check_manifests(tree: _Tree, ledger: str) -> None:
    """Read the manifests of a ledger in day order and walk the hash chain."""
    previous: _Manifest | None = None
    for day, directory in sorted(tree.day_dirs[ledger].items()):
        path = directory / MANIFEST_NAME
        if not path.is_file():
            tree.error(tree.rel(directory), "a day directory without manifest.json")
            continue
        raw = path.read_bytes()
        manifest = _Manifest(ledger=ledger, day=day, where=tree.rel(path), sha256=sha256_hex(raw))
        try:
            data = parse_canonical(raw)
        except CanonicalError as exc:
            tree.error(manifest.where, str(exc))
        else:
            _read_manifest(tree, manifest, data)
        for entry in manifest.entries:
            if entry.leaf_hash in tree.leaves:
                tree.error(manifest.where, f"leaf {entry.leaf_hash} is also in {tree.leaves[entry.leaf_hash]}; a record is committed once")
            else:
                tree.leaves[entry.leaf_hash] = manifest.where
        _check_chain_link(tree, manifest, previous)
        tree.manifests[ledger].append(manifest)
        previous = manifest
    tree.report.manifests[ledger] = len(tree.manifests[ledger])


def _check_chain_link(tree: _Tree, manifest: _Manifest, previous: _Manifest | None) -> None:
    """Each manifest names the hash of the manifest of the previous committed day of its ledger."""
    if not manifest.has_prev_field:
        return  # already reported as unreadable
    if previous is None:
        if manifest.prev_sha256 is not None:
            tree.error(
                manifest.where,
                "hash chain broken: this is the first manifest of the ledger in the tree, but it names a predecessor "
                f"({manifest.prev_sha256}); an earlier day is missing",
            )
        return
    if manifest.prev_sha256 != previous.sha256:
        tree.error(
            manifest.where,
            f"hash chain broken: prev_manifest_sha256 is {manifest.prev_sha256}, but the manifest of "
            f"{previous.day.isoformat()} hashes to {previous.sha256}",
        )
    if manifest.committed_at and previous.committed_at and manifest.committed_at <= previous.committed_at:
        tree.error(manifest.where, f"committed_at is not later than that of the manifest of {previous.day.isoformat()}")


# --------------------------------------------------------------------------- 4. resolutions


def _check_resolutions(tree: _Tree, ledger: str) -> None:
    """A question is resolved once; only an entry flagged as a correction may replace a resolution.

    A resolution enters the chain after the outcome became known: its ``resolved_at`` is
    not later than the ``committed_at`` of the manifest that carries it.
    """
    index: dict[str, list[dict[str, Any]]] = {}
    for manifest in tree.manifests[ledger]:
        for item in manifest.resolutions:
            question_id = item["question_id"]
            resolved_at = parse_time(item["resolved_at"])
            if resolved_at is not None and manifest.committed_at is not None and resolved_at > manifest.committed_at:
                tree.error(
                    manifest.where,
                    f"{question_id}: resolved_at {item['resolved_at']} is later than the commit that chains the "
                    f"resolution ({manifest.committed_at.strftime('%Y-%m-%dT%H:%M:%SZ')})",
                )
            if item["correction"]:
                tree.report.corrections.append((ledger, manifest.day.isoformat(), question_id))
                if question_id not in index:
                    tree.error(manifest.where, f"{question_id}: a correction of a question that has no earlier resolution")
            elif question_id in index:
                tree.error(manifest.where, f"{question_id} is resolved a second time without correction: true")
            entry = {key: value for key, value in item.items() if key != "question_id"}
            entry["chained_day"] = manifest.day.isoformat()
            index.setdefault(question_id, []).append(entry)
            tree.resolved_on[ledger].setdefault(question_id, manifest.day)

    path = resolutions_index_path(tree.public_dir, ledger)
    if path.is_file():
        if path.read_bytes() != canonical_bytes(index):
            tree.error(tree.rel(path), "differs from the index rebuilt from the manifests")
    elif tree.manifests[ledger]:
        tree.error(tree.rel(path), "the resolution index is missing")


def _check_early_exits(tree: _Tree) -> None:
    """A question a subscriber asked (rule q-user-v1) is resolved before its ``closes_at`` only by
    the editor's exit: VOID, with an editor's note as the source. A resolution with an outcome
    comes after the close. Corrections keep ``resolved_at``, so they are held to the same rule.
    The closing time is read from the registration a committed record fixes, else from the
    registration file of the question."""
    for manifest in tree.manifests["Q"]:
        for item in manifest.resolutions:
            question_id = item["question_id"]
            question = tree.pinned.get(question_id) or tree.question_by_id.get(question_id)
            resolved_at = parse_time(item["resolved_at"])
            if question is None or resolved_at is None or question.selection_rule != Q_USER_SELECTION_RULE:
                continue
            if resolved_at < question.closes_at and not (
                item["status"] == "VOID" and isinstance(item["source"], str) and item["source"].startswith("editor:")
            ):
                tree.error(
                    manifest.where,
                    f"{question_id}: resolved at {item['resolved_at']}, before the question closed "
                    f"({question.closes_at.strftime('%Y-%m-%dT%H:%M:%SZ')}); before the close a {Q_USER_SELECTION_RULE} "
                    "question ends only by the editor's exit, a VOID with an editor's note",
                )


# --------------------------------------------------------------------------- 5. continuity


def _check_continuity(tree: _Tree, ledger: str) -> None:
    """A question does not silently disappear between two manifests, and does not come back after its resolution.

    Once listed (with a record, or as missing), it is listed in the next manifest too,
    unless its resolution is in the chain by then, or, in ledger Q, the next manifest was
    committed at or after the question's ``closes_at``. That closing time is taken only
    from a registration that a committed record names, because only such a registration
    is fixed by the chain. A closed question is reported as awaiting resolution until its
    resolution is chained. A question whose resolution is in the chain is listed in no
    later manifest (and not in the manifest that chains it): nothing resolved gets a new record.
    """
    manifests = tree.manifests[ledger]
    resolved_on = tree.resolved_on[ledger]
    for manifest in manifests:
        if not manifest.readable:
            continue
        for question_id in sorted(manifest.listed()):
            chained = resolved_on.get(question_id)
            if chained is not None and chained <= manifest.day:
                tree.error(
                    manifest.where,
                    f"{question_id} is listed, but its resolution entered the chain on {chained.isoformat()}; "
                    "a resolved question gets no new record and is not rostered again",
                )
    awaiting: dict[str, _Question] = {}
    for current, following in zip(manifests, manifests[1:], strict=False):
        if not (current.readable and following.readable):
            continue  # their own errors are reported; nothing sound can be said about the step
        for question_id in sorted(current.listed() - following.listed()):
            chained = resolved_on.get(question_id)
            if chained is not None and chained <= following.day:
                continue
            reason = "it has no resolution in the chain by then"
            if ledger == "Q":
                question = tree.pinned.get(question_id)
                if question is None:
                    reason += ", and no committed record of it fixes its registration (so its closing time is not part of the chain)"
                elif following.committed_at is not None and following.committed_at >= question.closes_at:
                    awaiting[question_id] = question
                    continue
                else:
                    reason += " and it had not closed"
            tree.error(
                following.where,
                f"{question_id} was listed on {current.day.isoformat()} and is absent here, but {reason}",
            )
    for question_id, question in sorted(awaiting.items()):
        if question_id not in tree.resolved_on[ledger]:
            tree.report.awaiting_resolution.append((question_id, question.closes_at.strftime("%Y-%m-%dT%H:%M:%SZ")))


def _check_scheduled_ends(tree: _Tree, ledger: str) -> None:
    """A question's scheduled end is fixed by its first entry and never moves.

    It is the date from which a resolved question is scored; moving it later would pull a
    question into or out of the scored set after its forecasts were seen. The rule reads
    only the manifests, so it holds for hidden Ledger-M records too.
    """
    first: dict[str, tuple[str, date]] = {}
    for manifest in tree.manifests[ledger]:
        if not manifest.readable:
            continue
        for entry in manifest.entries:
            stated, day = first.setdefault(entry.question_id, (entry.scheduled_end, manifest.day))
            if entry.scheduled_end != stated:
                tree.error(
                    manifest.where,
                    f"{entry.question_id}: scheduled_end is {entry.scheduled_end} but it was {stated} in the "
                    f"manifest of {day.isoformat()}; the scheduled end of a question never changes",
                )


# --------------------------------------------------------------------------- 6. record files


def _check_record_fields(data: dict[str, Any]) -> list[str]:
    """Rules a record must satisfy on its own, whatever its day. Returns the violations."""
    problems: list[str] = []
    ledger, status, day = data["ledger"], data["status"], parse_day(data["day"])
    made_at, estimated_at = parse_time(data["made_at"]), parse_time(data["estimated_at"])
    if data["schema"] != RECORD_SCHEMA:
        problems.append(f"schema is not {RECORD_SCHEMA}")
    if not is_one_of(ledger, frozenset(LEDGERS)) or day is None or not isinstance(data["question_id"], str):
        return [*problems, "ledger, day or question_id is malformed"]
    if data["record_id"] != f"{ledger}:{data['day']}:{data['question_id']}":
        problems.append("record_id is not '<ledger>:<day>:<question_id>'")
    if not is_hash(data["nonce"]):
        problems.append("nonce is not 64 lower-case hex characters")
    text = data["question_text"]
    if not isinstance(text, str) or text != text.strip() or "\r" in text:
        problems.append("question_text is not normalised text")
    if not is_one_of(data["category"], CATEGORIES):
        problems.append(f"unknown category {data['category']!r}")
    if parse_day(data["scheduled_end"]) is None:
        problems.append("scheduled_end is not a date")
    if not is_one_of(data["reveal"], REVEAL_POLICIES):
        problems.append(f"unknown reveal policy {data['reveal']!r}")
    if not isinstance(data["rules_sha256"], str) or not isinstance(data["selection_rule"], str):
        problems.append("rules_sha256 and selection_rule must be strings")
    if data["research_sha256"] is not None and not is_hash(data["research_sha256"]):
        problems.append("research_sha256 is not a SHA-256 hash or null")
    if type(data["leak_flag"]) is not bool or type(data["fresh"]) is not bool:
        problems.append("leak_flag and fresh must be true or false")
    model = data["model"]
    if not isinstance(model, dict) or set(model) != MODEL_KEYS or not all(isinstance(v, str) for v in model.values()):
        problems.append(f"model does not have exactly the keys of {RECORD_SCHEMA}, all strings")
    else:
        for name in ("research_effort", "elicit_effort"):
            if model[name] not in MODEL_EFFORTS:
                problems.append(f"model.{name} {model[name][:40]!r} is not an effort level ({', '.join(MODEL_EFFORTS)})")

    for name in ("p_ind_bp", "blend_weight_bp", "baseline_bp"):
        if data[name] is not None and not is_bp(data[name]):
            problems.append(f"{name} is not an integer within 0..{BP_ONE}")
    interval = data["interval80_bp"]
    if data["abstain_reason"] is not None and not is_one_of(data["abstain_reason"], ABSTAIN_REASONS):
        problems.append(f"unknown abstain_reason {data['abstain_reason']!r}")
    if status == "FORECAST":
        if not is_bp(data["p_ind_bp"]) or not (isinstance(interval, list) and len(interval) == 2 and all(is_bp(v) for v in interval)):
            problems.append("FORECAST needs p_ind_bp and interval80_bp in bp")
        elif not interval[0] <= data["p_ind_bp"] <= interval[1]:
            problems.append("interval80_bp does not contain p_ind_bp")
    elif status == "ABSTAIN":
        if data["abstain_reason"] is None:
            problems.append("ABSTAIN needs abstain_reason")
        if data["p_ind_bp"] is not None or interval is not None:
            problems.append("ABSTAIN carries no probability")
    else:
        problems.append(f"unknown status {status!r}")

    if made_at is None or estimated_at is None:
        problems.append("made_at and estimated_at must be UTC times (YYYY-MM-DDTHH:MM:SSZ)")
    else:
        if made_at.date() != day:
            problems.append("made_at does not fall on the ledger day")
        if estimated_at > made_at:
            problems.append("estimated_at is after made_at")
        if data["fresh"] is not (estimated_at.date() == day):
            problems.append("fresh must be true exactly when estimated_at falls on the ledger day")

    if ledger == "M":
        if not PUBLIC_M_ID.fullmatch(data["question_id"]) or not (isinstance(data["event_id"], str) and PUBLIC_M_ID.fullmatch(data["event_id"])):
            problems.append("ledger M ids must be public opaque ids ('fd:' and 16 hex characters)")
        if data["baseline_bp"] is not None or data["registration_sha256"] is not None:
            problems.append("ledger M has no baseline_bp and no registration_sha256")
        if not is_hash(data["price_sha256"]) or not is_bp(data["blend_weight_bp"]) or type(data["price_extreme"]) is not bool:
            problems.append("ledger M needs blend_weight_bp, price_extreme and price_sha256, the hash of its price part")
    else:
        if any(data[name] is not None for name in ("price_sha256", "blend_weight_bp", "price_extreme")):
            problems.append("ledger Q carries no market fields")
        if not is_bp(data["baseline_bp"]) or not is_hash(data["registration_sha256"]):
            problems.append("ledger Q needs baseline_bp and registration_sha256")
        if not PUBLIC_Q_ID.fullmatch(data["question_id"]) or not (isinstance(data["event_id"], str) and PUBLIC_Q_EVENT_ID.fullmatch(data["event_id"])):
            problems.append("ledger Q ids look like 'q:<slug>' and 'q-event:<slug>'")
    return problems


def _check_price_fields(price: dict[str, Any], record: dict[str, Any]) -> list[str]:
    """Rules of the price part of a well-formed Ledger-M record, whatever its protocol. Returns the violations."""
    problems: list[str] = []
    quote, made_at = price["quote"], parse_time(record["made_at"])
    if price["schema"] != PRICE_SCHEMA:
        problems.append(f"schema is not {PRICE_SCHEMA}")
    if price["record_id"] != record["record_id"]:
        problems.append(f"record_id is {price['record_id']!r} but the record beside it is {record['record_id']!r}")
    if not is_hash(price["nonce"]):
        problems.append("nonce is not 64 lower-case hex characters")
    if not is_bp(price["p_blend_bp"]):
        problems.append(f"p_blend_bp is not an integer within 0..{BP_ONE}")
    if not isinstance(quote, dict) or set(quote) != QUOTE_KEYS:
        return [*problems, f"quote does not have exactly the keys of {PRICE_SCHEMA}"]
    if not all(is_bp(quote[name]) for name in ("bid_bp", "ask_bp", "mid_bp")) or quote["source"] != QUOTE_SOURCE:
        return [*problems, "quote needs bid, ask and mid in bp and a known source"]
    bid, ask, mid = quote["bid_bp"], quote["ask_bp"], quote["mid_bp"]
    if not 0 < bid <= mid <= ask < BP_ONE:
        problems.append("quote must satisfy 0 < bid <= mid <= ask < 10000")
    if abs(2 * mid - (bid + ask)) > 1:
        problems.append("quote mid is not the midpoint of bid and ask")
    observed_at = parse_time(quote["observed_at"])
    if observed_at is None:
        problems.append("quote.observed_at must be a UTC time")
    elif made_at is not None:
        if observed_at.date().isoformat() != record["day"]:
            problems.append("the quote does not fall on the ledger day")
        if observed_at < made_at:
            problems.append("the quote was observed before the estimate was made")
    if record["status"] == "ABSTAIN" and price["p_blend_bp"] != mid:
        problems.append("an ABSTAIN record of ledger M must publish the market mid")
    return problems


def _check_price_against_day(manifest: _Manifest, price: dict[str, Any], record: dict[str, Any]) -> list[str]:
    """Rules that tie a well-formed price part to the commit time and the protocol of its day."""
    problems: list[str] = []
    protocol, committed_at = manifest.protocol, manifest.committed_at
    quote = price["quote"]
    made_at, observed_at = parse_time(record["made_at"]), parse_time(quote["observed_at"])
    if protocol is None or committed_at is None or made_at is None or observed_at is None:
        return problems  # the manifest's own errors are already reported
    if observed_at > committed_at:
        problems.append("the quote was observed after the manifest's committed_at")
    if (observed_at - made_at).total_seconds() > protocol.max_quote_lag_s:
        problems.append(f"the quote was taken more than {protocol.max_quote_lag_s} s after the estimate was made")
    if (committed_at - observed_at).total_seconds() > protocol.max_quote_age_s:
        problems.append(f"the quote was more than {protocol.max_quote_age_s} s old at commit time")
    low, high = protocol.extreme_band_bp
    if record["price_extreme"] is not (not low <= quote["mid_bp"] <= high):
        problems.append(
            f"the record says price_extreme {str(record['price_extreme']).lower()}, but the mid is {quote['mid_bp']} bp "
            f"and the protocol scores {low} to {high} bp"
        )
    if record["status"] == "FORECAST":
        expected = blend_bp(record["p_ind_bp"], quote["mid_bp"], protocol.weight_bp, protocol.market_band_bp, protocol.ind_clamp_bp)
        if abs(price["p_blend_bp"] - expected) > 1:
            problems.append(f"p_blend_bp is {price['p_blend_bp']} but the blend rule gives {expected}")
    return problems


def _check_record_against_day(tree: _Tree, manifest: _Manifest, entry: _Entry, data: dict[str, Any]) -> list[str]:
    """Rules that tie a well-formed record to its manifest, its protocol and its question."""
    problems: list[str] = []
    for name, expected in (
        ("ledger", manifest.ledger),
        ("day", manifest.day.isoformat()),
        ("question_id", entry.question_id),
        ("reveal", entry.reveal),
        ("scheduled_end", entry.scheduled_end),
    ):
        if data[name] != expected:
            problems.append(f"{name} is {data[name]!r} but the manifest entry says {expected!r}")
    protocol, committed_at = manifest.protocol, manifest.committed_at
    made_at = parse_time(data["made_at"])
    if protocol is None or committed_at is None or made_at is None:
        return problems  # the manifest's own errors are already reported
    if made_at > committed_at:
        problems.append("made_at is after the manifest's committed_at")

    if manifest.ledger == "M":
        if data["blend_weight_bp"] != protocol.weight_bp:
            problems.append(f"blend_weight_bp is {data['blend_weight_bp']} but the protocol says {protocol.weight_bp}")
    else:
        question = tree.questions.get(data["registration_sha256"])
        if question is None:
            problems.append(f"registration_sha256 names questions/{data['registration_sha256']}.json, which is not a usable file of the tree")
        else:
            if question.id == data["question_id"]:
                tree.pinned.setdefault(question.id, question)  # this committed record fixes the registration
            if (question.id, question.text, question.baseline_bp) != (data["question_id"], data["question_text"], data["baseline_bp"]):
                problems.append("id, text or baseline_bp differ from the registered question")
            if data["selection_rule"] != question.selection_rule:
                problems.append(
                    f"selection_rule is {data['selection_rule']!r} but the registration states {question.selection_rule!r}"
                )
            elif question.selection_rule not in protocol.q_rules:
                problems.append(
                    f"selection rule {question.selection_rule!r} is not registered in the protocol in force "
                    f"({', '.join(sorted(protocol.q_rules)) or 'none'})"
                )
            differing = [
                f"{name} is {data[name]!r} but the registration says {expected!r}"
                for name, expected in (
                    ("event_id", question.cluster),
                    ("category", question.category),
                    ("scheduled_end", question.resolves_on),
                )
                if data[name] != expected
            ]
            problems += differing
            if manifest.day < question.opens_on:
                problems.append(f"committed before the question opened ({question.opens_on.isoformat()})")
            if committed_at >= question.closes_at:
                problems.append("committed at or after the question closed")
    return problems


def _claim_nonce(tree: _Tree, where: str, nonce: Any) -> None:
    """Every record and every price part has a nonce of its own."""
    if not isinstance(nonce, str):
        return
    if nonce in tree.nonces:
        tree.error(where, f"the nonce is also used by {tree.nonces[nonce]}; every record has its own")
    else:
        tree.nonces[nonce] = where


def _check_price_file(tree: _Tree, manifest: _Manifest, path: Path, record: dict[str, Any]) -> None:
    """A price file is exactly the price part that the committed record beside it names by its hash."""
    where = tree.rel(path)
    raw = path.read_bytes()
    tree.report.price_parts_checked += 1
    if sha256_hex(raw) != record["price_sha256"]:
        tree.error(where, "the file does not hash to the price_sha256 of the record beside it: its content was changed")
        return
    try:
        price = parse_canonical(raw)
    except CanonicalError as exc:
        tree.error(where, str(exc))
        return
    if not isinstance(price, dict) or set(price) != PRICE_KEYS:
        tree.error(where, f"the key set differs from {PRICE_SCHEMA}")
        return
    for problem in _check_price_fields(price, record) or _check_price_against_day(manifest, price, record):
        tree.error(where, problem)
    _claim_nonce(tree, where, price["nonce"])


def _check_record_files(tree: _Tree, ledger: str) -> None:
    """Every record file is exactly the committed record: it hashes to a leaf of its day's manifest.
    In ledger M the price file beside it, where there is one, is checked with it."""
    manifests = {manifest.day: manifest for manifest in tree.manifests[ledger]}
    checked = 0
    for (day, leaf), path in sorted(tree.record_files[ledger].items()):
        where = tree.rel(path)
        manifest = manifests.get(day)
        entry = next((e for e in manifest.entries if e.leaf_hash == leaf), None) if manifest else None
        if manifest is None or entry is None:
            tree.error(where, "the file name is not a leaf of the manifest of its day")
            continue
        raw = path.read_bytes()
        checked += 1
        if leaf_hash(raw) != leaf:
            tree.error(where, "the record does not hash to its leaf and file name: its content was changed")
            continue
        try:
            data = parse_canonical(raw)
        except CanonicalError as exc:
            tree.error(where, str(exc))
            continue
        if not isinstance(data, dict) or set(data) != RECORD_KEYS:
            tree.error(where, f"the key set differs from {RECORD_SCHEMA}")
            continue
        problems = _check_record_fields(data)
        well_formed = not problems
        if well_formed:
            problems = _check_record_against_day(tree, manifest, entry, data)
        for problem in problems:
            tree.error(where, problem)
        _claim_nonce(tree, where, data["nonce"])
        if ledger == "M" and well_formed and (day, leaf) in tree.price_files:
            _check_price_file(tree, manifest, tree.price_files[(day, leaf)], data)
    tree.report.records_checked[ledger] = checked


# --------------------------------------------------------------------------- 7. reveal rules


def _check_reveal(tree: _Tree, ledger: str) -> None:
    """Which record files must exist, and which must not.

    An ``immediate`` entry is public from its day. An ``on_resolution`` entry stays hidden
    until the resolution of its question is in the chain; from then on its file must be
    there. A withdrawn Ledger-M record has no file and its leaf is listed in ``withdrawn/``.
    A price file stands only beside a record file. A record of ledger M without one is not an
    error: how many there are is reported as not checked.
    """
    available = ledger == "Q" or tree.records_dir is not None
    files = tree.record_files[ledger]
    n_entries = 0
    for manifest in tree.manifests[ledger]:
        for entry in manifest.entries:
            n_entries += 1
            label = f"entry {entry.question_id} (leaf {entry.leaf_hash})"
            if ledger == "Q" and entry.reveal != "immediate":
                tree.error(manifest.where, f"{label}: every Ledger-Q entry is revealed immediately")
            if not available:
                continue
            has_file = (manifest.day, entry.leaf_hash) in files
            if ledger == "M" and entry.leaf_hash in tree.withdrawn:
                if has_file:
                    tree.error(manifest.where, f"{label} is listed as withdrawn but its record file is still there")
                continue
            resolved = entry.question_id in tree.resolved_on[ledger]
            if entry.reveal == "immediate" and not has_file:
                tree.error(manifest.where, f"{label} is immediate but its record file is missing")
            elif entry.reveal != "immediate" and resolved and not has_file:
                tree.error(manifest.where, f"{label}: the question is resolved but the record file is missing")
            elif entry.reveal != "immediate" and not resolved and has_file:
                tree.error(manifest.where, f"{label}: a record file for an on_resolution entry of an unresolved question")
    if not available and n_entries:
        tree.report.not_checked.append(
            f"ledger {ledger}: the content of {n_entries} record(s) and the reveal rules (which record files must "
            "exist and which must not); give the records directory with --records"
        )
    if ledger == "M":
        for (day, leaf), path in sorted(tree.price_files.items()):
            if (day, leaf) not in files:
                tree.error(tree.rel(path), "a price file without the record file it belongs to")
        bare = sorted(key for key in files if key not in tree.price_files)
        if bare:
            named = ""
            if len(bare) < len(files):  # the site serves price files, so one that is missing is named
                named = " (" + ", ".join(f"{day.isoformat()} {leaf}" for day, leaf in bare[:MAX_NAMED])
                named += f" and {len(bare) - MAX_NAMED} more)" if len(bare) > MAX_NAMED else ")"
            tree.report.not_checked.append(
                f"ledger M: {len(bare)} record(s) without the price file beside them (<leaf_hash>{PRICE_SUFFIX}){named}: "
                "the market price, the time it was taken, the published blend, and price_extreme, which leaves a record "
                "out of the scores; the rest of these records was checked"
            )
        known = {entry.leaf_hash for manifest in tree.manifests["M"] for entry in manifest.entries}
        for leaf in sorted(tree.withdrawn - known):
            tree.error(tree.rel(withdrawn_path(tree.public_dir)), f"lists the leaf {leaf}, which no Ledger-M manifest contains")


def _check_free_set(tree: _Tree) -> None:
    """The Ledger-M questions revealed immediately are fixed by the first manifest of each ISO week.

    The week's free set is the set of question ids that the week's first manifest reveals
    immediately. In every later manifest of that week an entry is ``immediate`` exactly
    when its question is in that set: the set gains no member (a question chosen after a
    forecast was seen) and loses none (a free forecast hidden later in the week). The set
    never exceeds the ``free_per_week`` of any manifest's protocol in that week, and the
    free-set numbers (``free_per_week``, ``free_set_rotation``) of the protocols that the
    week's manifests name are the same: they change only between ISO weeks.

    Which markets the rotation puts in the set cannot be re-checked here: it follows the
    venue's 30-day trading volumes, which the tree does not hold.
    """
    weeks: dict[str, list[_Manifest]] = {}
    for manifest in tree.manifests["M"]:
        if manifest.readable:
            weeks.setdefault(iso_week(manifest.day), []).append(manifest)
    for week, manifests in weeks.items():
        first = manifests[0]
        free_set = {entry.question_id for entry in first.entries if entry.reveal == "immediate"}
        over_limit_reported = False
        numbers_of = {
            id(manifest): (manifest.protocol.free_per_week, manifest.protocol.free_set_rotation)
            for manifest in manifests
            if manifest.protocol is not None
        }
        reference = next((m for m in manifests if id(m) in numbers_of), None)
        for manifest in manifests:
            if reference is None or manifest is reference or id(manifest) not in numbers_of:
                continue
            if numbers_of[id(manifest)] != numbers_of[id(reference)]:
                was, now = numbers_of[id(reference)], numbers_of[id(manifest)]
                tree.error(
                    manifest.where,
                    f"the free-set numbers changed within week {week}: this manifest's protocol has free_per_week "
                    f"{now[0]} and free_set_rotation {now[1]}, the manifest of {reference.day.isoformat()} had "
                    f"{was[0]} and {was[1]}; they may change only between ISO weeks",
                )
        for manifest in manifests:
            for entry in manifest.entries if manifest is not first else ():
                if entry.reveal == "immediate" and entry.question_id not in free_set:
                    tree.error(
                        manifest.where,
                        f"{entry.question_id} is revealed immediately, but it was not in the free set of week {week} "
                        f"in the week's first manifest ({first.day.isoformat()}); the set is fixed for the week",
                    )
                elif entry.reveal != "immediate" and entry.question_id in free_set:
                    tree.error(
                        manifest.where,
                        f"{entry.question_id} is in the free set of week {week} (fixed on {first.day.isoformat()}), "
                        "but this record is hidden until resolution; a free record is never hidden later in the week",
                    )
            limit = manifest.protocol.free_per_week if manifest.protocol else None
            if limit is not None and len(free_set) > limit and not over_limit_reported:
                tree.error(manifest.where, f"{len(free_set)} questions are revealed immediately in week {week}; the protocol allows {limit}")
                over_limit_reported = True


# --------------------------------------------------------------------------- 8. HEAD and the summary


def _check_score_params(tree: _Tree) -> None:
    """A score report is computed with the scoring parameters of the protocol in force on its day.

    That protocol is the one named by the most recently committed manifest (by
    ``committed_at``, across both ledgers) on or before the report's day, the rule
    ``score_from_tree`` uses. A report whose ``params`` differ was computed under rules that
    the chain does not hold, and its numbers cannot be reproduced from the tree.
    """
    manifests = [m for ledger in LEDGERS for m in tree.manifests[ledger] if m.committed_at is not None]
    for day_text, params in sorted(tree.score_params.items()):
        day = parse_day(day_text)
        if day is None:
            continue
        current = [m for m in manifests if m.day <= day]
        if not current:
            continue
        latest = max(current, key=lambda m: (m.committed_at, m.ledger))
        protocol = tree.protocols.get(latest.protocol_sha256 or "")
        if protocol is None:
            continue  # reported with the manifest
        if params != protocol.scoring:
            tree.error(
                tree.rel(tree.score_files[day_text]),
                f"the report's params are not the scoring section of protocol {latest.protocol_sha256}, which the "
                f"latest manifest up to {day_text} ({latest.where}) names: the scores were computed under other rules",
            )


def _coverage_of(ledger: str, used: Sequence[_Manifest], as_of_day: date) -> dict[str, Any]:
    """The ``coverage`` entry a score report as of ``as_of_day`` states for these manifests of a ledger."""
    if not used:
        return {"ledger": ledger, "first_day": None, "calendar_days": 0, "committed_days": 0, "gap_days": [],
                "rostered_question_days": 0, "committed_question_days": 0}  # fmt: skip
    first_day = used[0].day
    committed = {manifest.day for manifest in used}
    calendar = [first_day + timedelta(days=offset) for offset in range((as_of_day - first_day).days + 1)]
    return {
        "ledger": ledger,
        "first_day": first_day.isoformat(),
        "calendar_days": len(calendar),
        "committed_days": len(used),
        "gap_days": [day.isoformat() for day in calendar if day not in committed],
        "rostered_question_days": sum(len(m.entries) + len(m.missing) for m in used),
        "committed_question_days": sum(len(m.entries) for m in used),
    }


def _check_score_chain(tree: _Tree) -> None:
    """A score report names the chain it was computed from: ``head`` and ``coverage`` match the manifests.

    ``head`` names, per ledger, the latest manifest the report used. A report as of a day
    uses every manifest up to that day; it may have been written before that same day's
    manifest of a ledger was committed (a later run of the day commits it), so the latest
    manifest of an earlier day is accepted too. Anything else (no head while earlier days
    are committed, a manifest that is not in the chain or not the latest) means the report
    was computed from another database than the one that wrote the chain, such as an older
    backup or an empty one, and its numbers are not those of the published ledger.
    ``coverage`` must then be exactly what those manifests give.
    """
    for day_text, (head, coverage) in sorted(tree.score_chain.items()):
        where = tree.rel(tree.score_files[day_text])
        day = parse_day(day_text)
        if day is None:
            continue
        if not isinstance(head, dict) or not set(head) <= set(LEDGERS):
            tree.error(where, f"head must map ledgers ({', '.join(LEDGERS)}) to manifest hashes")
            continue
        stated = {entry.get("ledger"): entry for entry in coverage if isinstance(entry, dict)} if isinstance(coverage, list) else {}
        if not isinstance(coverage, list) or len(stated) != len(coverage) or set(stated) != set(LEDGERS):
            tree.error(where, f"coverage must hold one entry for each ledger ({', '.join(LEDGERS)})")
            stated = {}
        for ledger in LEDGERS:
            chain = sorted((m for m in tree.manifests[ledger] if m.day <= day), key=lambda m: m.day)
            before = [m for m in chain if m.day < day]
            allowed: dict[str, int] = {}  # manifest hash -> how many manifests the report used, minus one
            if chain:
                allowed[chain[-1].sha256] = len(chain) - 1
            if before:
                allowed[before[-1].sha256] = len(before) - 1  # written before that day's manifest was committed
            named = head.get(ledger)
            if named is None:
                if before:
                    tree.error(
                        where,
                        f"head names no manifest of ledger {ledger}, but {before[-1].where} was committed before "
                        f"{day_text}: the report was not computed from this ledger's chain",
                    )
                    continue
                used: list[_Manifest] = []
            elif named not in allowed:
                expected = " or ".join(sorted(allowed)) or "none"
                tree.error(
                    where,
                    f"head names {named!r} for ledger {ledger}, which is not the latest manifest up to {day_text} "
                    f"(expected {expected}): the report was not computed from this ledger's chain",
                )
                continue
            else:
                used = chain[: allowed[named] + 1]
            if ledger in stated and all(m.readable for m in used):
                expected_coverage = _coverage_of(ledger, used, day)
                if stated[ledger] != expected_coverage:
                    tree.error(
                        where,
                        f"the coverage of ledger {ledger} is not what the manifests up to its head give "
                        f"(expected {json.dumps(expected_coverage, sort_keys=True)})",
                    )


def _check_head(tree: _Tree) -> None:
    """``HEAD.json`` names the latest manifest of each ledger: its day, its hash and its root."""
    for ledger in LEDGERS:
        if tree.manifests[ledger]:
            last = tree.manifests[ledger][-1]
            tree.report.head[ledger] = {"day": last.day.isoformat(), "manifest_sha256": last.sha256, "root": last.root or ""}
    path = head_path(tree.public_dir)
    if not path.is_file():
        tree.error(HEAD_NAME, "missing")
        return
    try:
        head = parse_canonical(path.read_bytes())
    except CanonicalError as exc:
        tree.error(HEAD_NAME, str(exc))
        return
    if head != tree.report.head:
        tree.error(HEAD_NAME, f"does not match the latest manifests: expected {canonical_bytes(tree.report.head).decode()}")


class OtsProofError(ValueError):
    """The bytes are not an OpenTimestamps proof of the manifest."""


def ots_attestations(proof: bytes, manifest_sha256: str) -> list[str]:
    """The attestations of an OpenTimestamps proof over the manifest with this SHA-256, by kind.

    Reads the proof the way the OpenTimestamps client does: header, digest, then the tree
    of operations down to every attestation, and nothing after it. Each attestation is
    ``bitcoin``, ``pending`` (a calendar server's promise), ``litecoin`` or ``unknown``.
    Nothing here can tell whether an attestation is true: that needs the Bitcoin chain and
    ``ots verify``. Raises ``OtsProofError`` when the bytes are not such a proof.
    """
    if not proof.startswith(OTS_HEADER):
        raise OtsProofError("not an OpenTimestamps proof: the file does not start with the proof header")
    digest_end = len(OTS_HEADER) + 32
    if proof[len(OTS_HEADER):digest_end].hex() != manifest_sha256:
        raise OtsProofError(
            "an OpenTimestamps proof over other bytes than the manifest beside it: the manifest was changed "
            "after it was stamped, or the proof belongs to another file"
        )
    position = digest_end

    def read(n: int) -> bytes:
        nonlocal position
        if position + n > len(proof):
            raise OtsProofError("not a complete OpenTimestamps proof: it ends in the middle of an item")
        position += n
        return proof[position - n:position]

    def read_varuint() -> int:
        value, shift = 0, 0
        while True:
            byte = read(1)[0]
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7
            if shift > 63:
                raise OtsProofError("not a complete OpenTimestamps proof: a length is too long")

    def read_varbytes(low: int, high: int) -> bytes:
        size = read_varuint()
        if not low <= size <= high:
            raise OtsProofError(f"not a complete OpenTimestamps proof: a field of {size} bytes")
        return read(size)

    found: list[str] = []
    # A timestamp is a list of items; an item after 0xff is followed by more items of the same
    # timestamp, the last one is not. An item is an attestation, or an operation followed by
    # the timestamp of its result, one level deeper. ``open_levels`` holds the depth of every
    # timestamp whose last item has not been read yet; the innermost is read first.
    open_levels = [0]
    while open_levels:
        level = open_levels[-1]
        tag = read(1)[0]
        if tag == 0xFF:
            tag = read(1)[0]
        else:
            open_levels.pop()  # the last item of this timestamp
        if tag == 0x00:
            found.append(OTS_ATTESTATIONS.get(read(8), "unknown"))
            read_varbytes(0, 8192)
        elif tag in OTS_BINARY_OPS or tag in OTS_UNARY_OPS:
            if tag in OTS_BINARY_OPS:
                read_varbytes(1, 4096)
            if level + 1 > OTS_MAX_DEPTH:
                raise OtsProofError("not a complete OpenTimestamps proof: nested too deeply")
            open_levels.append(level + 1)
        else:
            raise OtsProofError(f"not a complete OpenTimestamps proof: unknown operation 0x{tag:02x}")
    if position != len(proof):
        raise OtsProofError("not a complete OpenTimestamps proof: bytes follow the end of the proof")
    return found


def _check_anchors(tree: _Tree) -> None:
    """Which days have an external time proof over their manifest.

    Only OpenTimestamps proofs are read. One that is not a proof of the manifest beside it
    is an error: over other bytes (the manifest was changed after it was stamped, or the
    proof was moved from another day), or not a complete proof (a header and a digest
    alone can be written by anyone at any time). A readable proof is counted as present,
    not as verified: this script cannot check its attestations against the Bitcoin chain,
    and the report says so. A proof whose only attestations are pending (calendar
    promises, no Bitcoin attestation yet) is listed. A proof of any other kind cannot be
    read here: it is listed as not checked and its day stays among the days whose date
    is the operator's statement.
    """
    unchecked: dict[str, int] = {}
    for ledger in LEDGERS:
        for manifest in tree.manifests[ledger]:
            for kind, path in sorted(tree.anchor_files.get((ledger, manifest.day), {}).items()):
                if kind != "ots":
                    unchecked[kind] = unchecked.get(kind, 0) + 1
                    continue
                try:
                    attestations = ots_attestations(path.read_bytes(), manifest.sha256)
                except OtsProofError as exc:
                    tree.error(tree.rel(path), str(exc))
                    continue
                tree.report.anchor_kinds[kind] = tree.report.anchor_kinds.get(kind, 0) + 1
                tree.anchored.add((ledger, manifest.day))
                if "bitcoin" not in attestations:
                    tree.report.pending_proof_days.setdefault(ledger, []).append(manifest.day.isoformat())
    for kind, count in sorted(unchecked.items()):
        tree.report.not_checked.append(
            f"{count} time proof(s) of kind '{kind}': this script reads only OpenTimestamps proofs (.ots), so "
            "their days are listed as days without an external time proof"
        )


def _summarise(tree: _Tree) -> None:
    """Facts a reader should know that are not errors."""
    report = tree.report
    for ledger in LEDGERS:
        manifests = tree.manifests[ledger]
        if not manifests:
            continue
        days = {manifest.day for manifest in manifests}
        first, last = manifests[0].day, manifests[-1].day
        report.gap_days[ledger] = [
            (first + timedelta(days=i)).isoformat() for i in range((last - first).days) if first + timedelta(days=i) not in days
        ]
        report.unanchored_days[ledger] = [m.day.isoformat() for m in manifests if (ledger, m.day) not in tree.anchored]
        protocol_in_force = None
        for manifest in manifests:
            if manifest.protocol_sha256 and manifest.protocol_sha256 != protocol_in_force:
                protocol_in_force = manifest.protocol_sha256
                report.protocols.append((ledger, manifest.day.isoformat(), protocol_in_force))
    for manifest in tree.manifests["Q"]:
        for entry in manifest.entries:
            question = tree.pinned.get(entry.question_id)
            if question and manifest.committed_at and entry.question_id not in report.lead_times_s:
                report.lead_times_s[entry.question_id] = int((question.closes_at - manifest.committed_at).total_seconds())


# --------------------------------------------------------------------------- entry points


def verify_tree(public_dir: str | Path, records_dir: str | Path | None = None) -> VerifyReport:
    """Check a copy of the public ledger tree and, when given, the Ledger-M record files.

    Never raises for anything it finds in the tree: every finding is a line in
    ``VerifyReport.errors``. The tree is good when that list is empty.
    """
    tree = _Tree(
        public_dir=Path(public_dir),
        records_dir=None if records_dir is None else Path(records_dir),
        report=VerifyReport(public_dir=str(public_dir), records_dir=None if records_dir is None else str(records_dir)),
    )
    if not tree.public_dir.is_dir():
        tree.error(str(public_dir), "not a directory")
        return tree.report
    if tree.records_dir is not None and not tree.records_dir.is_dir():
        tree.error(str(records_dir), "the records directory does not exist")
        return tree.report
    try:
        _scan_public_dir(tree)
        if tree.records_dir is not None:
            _scan_records_dir(tree)
        _check_no_venue_price(tree)
        _check_score_files(tree)
        _load_protocols(tree)
        _load_questions(tree)
        _load_withdrawn(tree)
        for ledger in LEDGERS:
            _check_manifests(tree, ledger)
            _check_resolutions(tree, ledger)
            _check_record_files(tree, ledger)  # before continuity: records fix the registrations it reads
            if ledger == "Q":
                _check_early_exits(tree)
            _check_continuity(tree, ledger)
            _check_scheduled_ends(tree, ledger)
            _check_reveal(tree, ledger)
        _check_free_set(tree)
        _check_score_params(tree)
        _check_score_chain(tree)
        _check_head(tree)
        _check_anchors(tree)
        _summarise(tree)
    except OSError as exc:
        tree.error(str(exc.filename or public_dir), f"could not be read ({exc.strerror or exc}); the verification is incomplete")
    except RecursionError:
        tree.error(str(public_dir), "a file is nested too deeply to be read; the verification is incomplete")
    return tree.report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a copy of the public forecast ledger. Exit status 0 means no error was found.",
    )
    parser.add_argument("public_dir", help="directory of the public ledger tree (the one that holds HEAD.json)")
    parser.add_argument("--records", metavar="DIR", help="directory of the Ledger-M record files, to check them as well")
    args = parser.parse_args(argv)
    report = verify_tree(args.public_dir, args.records)
    print(report.render())
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
