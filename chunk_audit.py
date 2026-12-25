#!/usr/bin/env python3
"""Offline literal source-span audit for already-exported RAG chunks."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

MAX_INPUT = 2 * 1024 * 1024
MAX_SOURCE_BYTES = 1024 * 1024
MAX_CHUNKS = 2048
UNITS = {"codepoint", "utf8-byte", "utf16-code-unit"}
MODES = {"complete", "partial"}
ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z", re.ASCII)
HASH_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class InputError(ValueError):
    """A malformed or unverified input envelope, not a chunk finding."""


def _error(code: str) -> None:
    # No source strings, filenames or supplied values in diagnostics.
    raise InputError(code)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _error("duplicate_json_key")
        result[key] = value
    return result


def _constant(_):
    _error("invalid_json_constant")


def _utf8(text: str) -> bytes:
    try:
        return text.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        _error("invalid_unicode")


def _object(value, keys, code):
    if type(value) is not dict or set(value) != keys:
        _error(code)


def parse(data: bytes) -> dict:
    if type(data) is not bytes:
        _error("input_must_be_bytes")
    if len(data) > MAX_INPUT:
        _error("input_too_large")
    try:
        return json.loads(data.decode("utf-8", errors="strict"),
                          object_pairs_hook=_pairs, parse_constant=_constant)
    except InputError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        _error("invalid_json")


def _boundaries(source: str, unit: str):
    # Map only valid boundaries in the declared coordinate system to the
    # Python Unicode code-point index. Never reinterpret a split boundary.
    if unit == "codepoint":
        return len(source), None
    out = {0: 0}
    offset = 0
    for i, char in enumerate(source, 1):
        offset += (len(char.encode("utf-8")) if unit == "utf8-byte"
                   else (2 if ord(char) > 0xffff else 1))
        out[offset] = i
    return offset, out


def _intervals(total: int, valid: list[tuple[int, int]]) -> dict:
    # Sweep half-open endpoints. Adjacent intervals do not overlap;
    # repeated/overlapping valid spans are counted once for coverage.
    events = {0: 0, total: 0}
    for start, end in valid:
        events[start] = events.get(start, 0) + 1
        events[end] = events.get(end, 0) - 1
    gaps, overlaps = [], []
    covered = overlap = 0
    level, last = 0, 0

    def append(ranges, a, b):
        if ranges and ranges[-1][1] == a:
            ranges[-1][1] = b
        else:
            ranges.append([a, b])

    for pos in sorted(events):
        length = pos - last
        if length:
            if level == 0:
                append(gaps, last, pos)
            else:
                covered += length
                if level >= 2:
                    overlap += length
                    append(overlaps, last, pos)
        level += events[pos]
        last = pos
    return {"total": total, "covered": covered, "uncovered": total - covered,
            "overlap": overlap, "gaps": gaps, "overlaps": overlaps}


def audit(payload: dict) -> dict:
    _object(payload, {"source", "source_sha256", "offset_unit", "coverage_mode", "chunks"},
            "invalid_envelope")
    source, digest = payload["source"], payload["source_sha256"]
    unit, mode, chunks = payload["offset_unit"], payload["coverage_mode"], payload["chunks"]
    if type(source) is not str:
        _error("invalid_source")
    source_bytes = _utf8(source)
    if len(source_bytes) > MAX_SOURCE_BYTES:
        _error("source_too_large")
    if type(digest) is not str or not HASH_RE.fullmatch(digest):
        _error("invalid_source_sha256")
    if hashlib.sha256(source_bytes).hexdigest() != digest:
        _error("source_sha256_mismatch")
    if type(unit) is not str or unit not in UNITS:
        _error("invalid_offset_unit")
    if type(mode) is not str or mode not in MODES:
        _error("invalid_coverage_mode")
    if type(chunks) is not list or len(chunks) > MAX_CHUNKS:
        _error("invalid_chunks")

    # Validate the entire record schema before producing any result.
    ids = set()
    chunk_text_bytes = 0
    for row in chunks:
        _object(row, {"id", "start", "end", "text"}, "invalid_chunk_record")
        identifier = row["id"]
        if type(identifier) is not str or not ID_RE.fullmatch(identifier):
            _error("invalid_chunk_id")
        if identifier in ids:
            _error("duplicate_chunk_id")
        ids.add(identifier)
        if type(row["start"]) is not int or type(row["end"]) is not int:
            _error("invalid_chunk_offset_type")
        if type(row["text"]) is not str:
            _error("invalid_chunk_text")
        chunk_text_bytes += len(_utf8(row["text"]))
        if chunk_text_bytes > MAX_INPUT:
            _error("chunk_text_too_large")

    total, boundaries = _boundaries(source, unit)
    result, valid, spans, repeat_cache = [], [], set(), {}
    findings = warnings = 0
    for row in chunks:
        start, end, text = row["start"], row["end"], row["text"]
        code = "match"
        notes = []
        if not (0 <= start < end <= total):
            code = "invalid_range"
        elif boundaries is not None and (start not in boundaries or end not in boundaries):
            code = "invalid_character_boundary"
        else:
            cp_start, cp_end = ((start, end) if boundaries is None else
                                (boundaries[start], boundaries[end]))
            if source[cp_start:cp_end] != text:
                code = "text_mismatch"
            else:
                valid.append((start, end))
                if (start, end) in spans:
                    notes.append("duplicate_span")
                spans.add((start, end))
                # Multiple literal occurrences are ambiguity, not proof that
                # the claimed correct occurrence is semantically the wrong one.
                if text not in repeat_cache:
                    first = source.find(text)
                    repeat_cache[text] = source.find(text, first + 1) != -1
                if repeat_cache[text]:
                    notes.append("repeated_literal")
        findings += int(code != "match")
        warnings += len(notes)
        result.append({"id": row["id"], "start": start, "end": end,
                       "result": code, "warnings": notes})
    coverage = _intervals(total, valid)
    complete_failed = mode == "complete" and coverage["uncovered"] > 0
    return {"schema": "rag-chunk-source-audit/v0.1", "source_sha256": digest,
            "offset_unit": unit, "coverage_mode": mode,
            "coverage": coverage, "chunks": result, "chunk_findings": findings,
            "warning_count": warnings, "coverage_requirement_failed": complete_failed,
            "passed": findings == 0 and not complete_failed}


class PrivacyArgumentParser(argparse.ArgumentParser):
    """Do not echo unexpected arguments: they may contain private values."""

    def error(self, _message):
        print(json.dumps({"schema": "rag-chunk-source-audit/v0.1",
                          "error": "invalid_cli_usage"}, sort_keys=True))
        raise SystemExit(2)


def main(argv=None) -> int:
    parser = PrivacyArgumentParser(prog="chunk_audit.py", description=__doc__,
                                   allow_abbrev=False)
    parser.add_argument("input", help="explicit JSON input file or - for standard input")
    args = parser.parse_args(argv)
    try:
        if args.input == "-":
            data = sys.stdin.buffer.read(MAX_INPUT + 1)
        else:
            with Path(args.input).open("rb") as stream:
                data = stream.read(MAX_INPUT + 1)
        report = audit(parse(data))
    except InputError as exc:
        print(json.dumps({"schema": "rag-chunk-source-audit/v0.1",
                          "error": str(exc)}, sort_keys=True))
        return 2
    except (OSError, ValueError):
        print(json.dumps({"schema": "rag-chunk-source-audit/v0.1",
                          "error": "input_unreadable"}, sort_keys=True))
        return 2
    print(json.dumps(report, sort_keys=True, ensure_ascii=True, separators=(",", ":")))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
