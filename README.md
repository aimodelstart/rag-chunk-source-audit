# RAG Chunk Source Audit

A small, offline Python CLI that verifies **already-exported chunks against the exact extracted text** before embedding or re-indexing. If two chunks are identical, a wrong repeated offset can silently point to an earlier occurrence. A chunk can also start inside a multibyte character when byte offsets are mistaken for character offsets. This tool checks the literal span and coverage, without loading models, connecting to a server, using a database, or guessing offsets.

## Run a synthetic example

Python 3.10+; standard library only. No installation or credentials.

```sh
python3 -B chunk_audit.py examples/complete.json
python3 -B chunk_audit.py examples/gap.json
python3 -B chunk_audit.py examples/unicode-bytes.json
python3 -B chunk_audit.py examples/unicode-utf16.json
python3 -B -m unittest -v
```

The second example deliberately returns exit 1. The text `A🙂가\nA🙂가\nEND` has 11 Unicode code points, 21 UTF-8 bytes and 13 UTF-16 code units. Both identical first chunks claim [0,4); the second occurrence [4,8) is uncovered. The report counts 7/11 covered code points, not 11/11, and warns on the duplicate span and repeated literal. These are synthetic data checks, not RAG accuracy or performance benchmarks.

## Input

One UTF-8 JSON object; use a supplied file or `-` to read stdin. Exact fields, duplicate JSON keys rejected:

- `source`: exact extracted text, not original PDF/file bytes.
- `source_sha256`: lowercase 64-hex SHA-256 of the source string encoded as UTF-8, computed independently when extraction is saved. The CLI checks equality; this is not proof of source origin or authenticity.
- `offset_unit`: `codepoint` (Python Unicode code points), `utf8-byte` (UTF-8 bytes) or `utf16-code-unit` (JavaScript-style UTF-16 code units). All offsets are zero-based, half-open [start,end). Byte or UTF-16 boundaries inside a character are invalid.
- `coverage_mode`: `complete` requires every source position covered by at least one matching chunk; `partial` still reports gaps but does not fail just for gaps.
- `chunks`: list of objects with exactly `id`, `start`, `end`, `text`. IDs are unique, 1–128 characters consisting of ASCII letters, digits, dots, underscores, colons or hyphens. Offsets must be JSON integers (booleans and floats are invalid). Text must equal the exact source slice, not a normalized or shortened variant.

No implicit trimming, CRLF conversion, Unicode normalization, prefix insertion, or auto-correction. If a splitter operates on transformed text, supply that exact extracted/normalized representation and independently saved digest. Do not assume tokenizer offsets are code-point offsets. An empty source with no chunks is valid; a nonempty source without chunks leaves the entire source uncovered. Intentional whitespace omissions can use partial mode, which does not certify complete coverage.

Optional application integration: run in an isolated process using a caller-supplied export. There are no paths or URLs inside the JSON schema, and the tool does not read any referenced data. Only the explicitly named input file or stdin is read. The JSON input cap is 2 MiB, source cap is 1 MiB UTF-8, at most 2048 chunks, and aggregate chunk text at most 2 MiB (the input cap also applies).

## Output

A deterministic JSON report on stdout (no chunk/source text):

- `chunks`: input-ordered IDs and offsets with a result: `match`, `invalid_range`, `invalid_character_boundary` or `text_mismatch`.
- Warnings for matching spans: `duplicate_span` for a later identical span, `repeated_literal` when the same exact text occurs more than once anywhere in the source (including overlapping occurrences). This is ambiguous, not proof that a valid claimed position is wrong.
- `coverage`: total, union covered, uncovered, overlap of two or more matching chunks, and half-open gap/overlap intervals in the declared unit. Invalid/mismatched chunks contribute no coverage. Overlap and repeated literals are not automatically defects; warnings are advisory, and repeated span is not counted twice.
- `chunk_findings`, `warning_count` (number of warning reasons), `coverage_requirement_failed`, and `passed`.

Exit 0: no invalid/mismatched spans and chosen coverage requirement met. Exit 1: valid input envelope but chunk finding or complete-coverage failure. Exit 2: invalid input envelope, digest mismatch, unreadable input or invalid CLI usage. Invalid JSON envelopes and invalid CLI usage return a reason-only JSON error rather than any supplied text or paths; the v0.1 report schema is unchanged in this v0.1.1 privacy fix. No external data is transmitted. IDs and source digest are included in the local report: choose non-sensitive IDs and treat report fingerprints as sensitive when sharing.

## What it does not prove

It cannot infer whether repeated text points to the intended occurrence, whether extraction faithfully represents original files, whether gaps in partial mode actually contain important content, or whether the source itself is authentic. It does not parse PDFs, tokenize, embed, retrieve, assess relevance/citations, authenticate, or test any model/database. It provides structural evidence for a debugging step, not a safety or semantic-quality guarantee.

## Why another tool?

LangChain's [knowledge-base docs](https://github.com/langchain-ai/docs/blob/main/src/oss/langchain/knowledge-base.mdx) describe `start_index` metadata. Its public issues [#41190](https://github.com/langchain-ai/langchain/issues/41190) and [#29884](https://github.com/langchain-ai/langchain/issues/29884) contain historical reports of earlier duplicate offsets and token-split offset errors. Those are upstream reports; this project has not reproduced the specific bugs on current LangChain.

[llm-splitter](https://github.com/nearform/llm-splitter) produces chunk ranges; [text-chipper](https://github.com/devel0mer/text-chipper) emits original/normalized offsets. This CLI is an independent checker for already-exported records from any splitter, not a replacement. [Ragas context precision](https://docs.ragas.io/en/stable/concepts/metrics/available_metrics/context_precision/) measures retrieval ranking, which is a separate problem. [ContextAudit](https://github.com/armanzareian/contextaudit) scans context packs; this tool instead focuses narrowly on source spans and coverage. No comparative performance or quality claim.

If the chunk spans match but later search results still omit part of an input, compare the actual serialized embedding request and its truncation behavior. The [Ollama embedding-input truncation guide](https://aimodelstart.com/en/guides/ollama-embedding-input-truncation/) covers that separate debugging step; this tool does not send or inspect requests.

Created by AI Model Start with AI assistance. Original code and synthetic fixtures; MIT license.
