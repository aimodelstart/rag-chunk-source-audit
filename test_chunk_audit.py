import hashlib
import json
import random
import subprocess
import sys
import unittest
from pathlib import Path

import chunk_audit as ca

ROOT = Path(__file__).resolve().parent
SOURCE = "A🙂가\nA🙂가\nEND"


def payload(source=SOURCE, unit="codepoint", mode="complete", chunks=()):
    return {"source": source, "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
            "offset_unit": unit, "coverage_mode": mode,
            "chunks": [{"id": f"c{i}", "start": a, "end": b, "text": t}
                       for i, (a, b, t) in enumerate(chunks)]}


class AuditTests(unittest.TestCase):
    def test_complete_codepoint(self):
        r = ca.audit(payload(chunks=[(0, 4, SOURCE[:4]), (4, 8, SOURCE[4:8]), (8, 11, "END")]))
        self.assertTrue(r["passed"])
        self.assertEqual(r["coverage"], {"total": 11, "covered": 11, "uncovered": 0,
                                         "overlap": 0, "gaps": [], "overlaps": []})
        self.assertEqual(r["chunks"][0]["warnings"], ["repeated_literal"])
        self.assertEqual(r["chunks"][1]["warnings"], ["repeated_literal"])

    def test_duplicate_earlier_span(self):
        r = ca.audit(payload(chunks=[(0, 4, SOURCE[:4]), (0, 4, SOURCE[4:8]), (8, 11, "END")]))
        self.assertFalse(r["passed"])
        self.assertEqual(r["coverage"]["gaps"], [[4, 8]])
        self.assertEqual(r["coverage"]["covered"], 7)
        self.assertEqual(r["coverage"]["overlap"], 4)
        self.assertEqual(r["chunks"][1]["warnings"], ["duplicate_span", "repeated_literal"])

    def test_complete_utf8(self):
        r = ca.audit(payload(unit="utf8-byte", chunks=[(0, 9, SOURCE[:4]), (9, 18, SOURCE[4:8]), (18, 21, "END")]))
        self.assertTrue(r["passed"])
        self.assertEqual(r["coverage"]["covered"], 21)

    def test_complete_utf16(self):
        r = ca.audit(payload(unit="utf16-code-unit", chunks=[(0, 5, SOURCE[:4]), (5, 10, SOURCE[4:8]), (10, 13, "END")]))
        self.assertTrue(r["passed"])
        self.assertEqual(r["coverage"]["covered"], 13)

    def test_split_utf8_emoji(self):
        r = ca.audit(payload(unit="utf8-byte", chunks=[(2, 5, "🙂")]))
        self.assertEqual(r["chunks"][0]["result"], "invalid_character_boundary")
        self.assertEqual(r["coverage"]["covered"], 0)

    def test_split_utf16_surrogate(self):
        r = ca.audit(payload(unit="utf16-code-unit", chunks=[(2, 3, "🙂")]))
        self.assertEqual(r["chunks"][0]["result"], "invalid_character_boundary")
        self.assertFalse(r["passed"])

    def test_wrong_unit_not_autofixed(self):
        r = ca.audit(payload(unit="utf8-byte", chunks=[(0, 4, SOURCE[:4])]))
        self.assertFalse(r["passed"])
        self.assertEqual(r["chunks"][0]["result"], "invalid_character_boundary")

    def test_tail_mismatch(self):
        r = ca.audit(payload(chunks=[(0, 8, SOURCE[:8]), (8, 11, "BAD")]))
        self.assertEqual(r["coverage"]["gaps"], [[8, 11]])
        self.assertEqual(r["chunks"][1]["result"], "text_mismatch")

    def test_intentional_overlap(self):
        r = ca.audit(payload(chunks=[(0, 6, SOURCE[:6]), (4, 11, SOURCE[4:])]))
        self.assertTrue(r["passed"])
        self.assertEqual(r["coverage"]["overlaps"], [[4, 6]])
        self.assertEqual(r["coverage"]["covered"], 11)

    def test_nested_and_triple_overlap(self):
        r = ca.audit(payload(source="abcdef", chunks=[(0, 6, "abcdef"), (1, 5, "bcde"), (2, 4, "cd")]))
        self.assertEqual(r["coverage"]["overlap"], 4)
        self.assertEqual(r["coverage"]["overlaps"], [[1, 5]])

    def test_partial_mode_reports_hole(self):
        r = ca.audit(payload(mode="partial", chunks=[(0, 4, SOURCE[:4])]))
        self.assertTrue(r["passed"])
        self.assertEqual(r["coverage"]["gaps"], [[4, 11]])
        self.assertFalse(r["coverage_requirement_failed"])

    def test_partial_mismatch_still_fails(self):
        r = ca.audit(payload(mode="partial", chunks=[(0, 4, "bad")]))
        self.assertFalse(r["passed"])
        self.assertEqual(r["chunk_findings"], 1)

    def test_empty_source_and_chunks(self):
        r = ca.audit(payload(source=""))
        self.assertTrue(r["passed"])
        self.assertEqual(r["coverage"]["gaps"], [])
        self.assertFalse(ca.audit(payload())["passed"])

    def test_hash_mismatch(self):
        p = payload(); p["source_sha256"] = "0" * 64
        with self.assertRaisesRegex(ca.InputError, "^source_sha256_mismatch$"):
            ca.audit(p)

    def test_duplicate_ids(self):
        p = payload(chunks=[(0, 4, SOURCE[:4]), (4, 8, SOURCE[4:8])])
        p["chunks"][1]["id"] = "c0"
        with self.assertRaisesRegex(ca.InputError, "^duplicate_chunk_id$"):
            ca.audit(p)

    def test_invalid_ranges(self):
        for start, end in [(-1, 1), (1, 0), (1, 1), (0, 99)]:
            with self.subTest(start=start, end=end):
                r = ca.audit(payload(chunks=[(start, end, "A")]))
                self.assertEqual(r["chunks"][0]["result"], "invalid_range")
                self.assertEqual(r["coverage"]["covered"], 0)

    def test_bool_float_offsets(self):
        for bad in [True, 1.0, "1"]:
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ca.InputError, "^invalid_chunk_offset_type$"):
                    ca.audit(payload(chunks=[(bad, 3, "a")]))

    def test_exact_crlf_and_combining(self):
        src = "e\u0301\r\n"
        r = ca.audit(payload(source=src, chunks=[(0, len(src), "é\n")]))
        self.assertEqual(r["chunks"][0]["result"], "text_mismatch")
        self.assertTrue(ca.audit(payload(source=src, chunks=[(0, len(src), src)]))["passed"])

    def test_duplicate_json_keys_nested(self):
        with self.assertRaisesRegex(ca.InputError, "^duplicate_json_key$"):
            ca.parse(b'{"source": {"x":1,"x":2}}')

    def test_invalid_json_unicode_constant(self):
        for bad in [b'{"a":NaN}', b'{"a":Infinity}', b'\xff', b'{"x":']:
            with self.subTest(bad=bad):
                with self.assertRaises(ca.InputError):
                    ca.parse(bad)

    def test_unpaired_surrogate_chunk(self):
        p = payload(chunks=[(0, 1, "A")])
        p["chunks"][0]["text"] = "\ud800"
        with self.assertRaisesRegex(ca.InputError, "^invalid_unicode$"):
            ca.audit(p)

    def test_unpaired_surrogate_source(self):
        p = payload(); p["source"] = "\ud800"
        with self.assertRaisesRegex(ca.InputError, "^invalid_unicode$"):
            ca.audit(p)

    def test_bad_unit_mode_and_unknown_field(self):
        for key, bad in [("offset_unit", "tokens"), ("coverage_mode", "ignore"), ("path", "/tmp/input")]:
            p = payload(); p[key] = bad
            with self.subTest(key=key):
                with self.assertRaises(ca.InputError):
                    ca.audit(p)

    def test_bad_id_and_no_text_logs(self):
        p = payload(chunks=[(0, 4, "secret text")]); p["chunks"][0]["id"] = "bad\nID"
        with self.assertRaisesRegex(ca.InputError, "^invalid_chunk_id$"):
            ca.audit(p)
        p["chunks"][0]["id"] = "x"
        report = json.dumps(ca.audit(p))
        self.assertNotIn("secret text", report)
        self.assertNotIn(SOURCE, report)

    def test_limits(self):
        with self.assertRaisesRegex(ca.InputError, "^input_too_large$"):
            ca.parse(b"x" * (ca.MAX_INPUT + 1))
        with self.assertRaisesRegex(ca.InputError, "^source_too_large$"):
            ca.audit(payload(source="x" * (ca.MAX_SOURCE_BYTES + 1)))
        p = payload(); p["chunks"] = [{}] * (ca.MAX_CHUNKS + 1)
        with self.assertRaisesRegex(ca.InputError, "^invalid_chunks$"):
            ca.audit(p)
        p = payload(chunks=[(0, 1, "x" * (ca.MAX_INPUT + 1))])
        with self.assertRaisesRegex(ca.InputError, "^chunk_text_too_large$"):
            ca.audit(p)

    def test_repeated_overlapping_literal(self):
        r = ca.audit(payload(source="aaa", chunks=[(0, 2, "aa"), (1, 3, "aa")]))
        self.assertEqual(r["chunks"][0]["warnings"], ["repeated_literal"])
        self.assertTrue(r["passed"])

    def test_deterministic_interval_oracle_all_units(self):
        rng = random.Random(20261226)
        for unit in ("codepoint", "utf8-byte", "utf16-code-unit"):
            for _ in range(100):
                src = "".join(rng.choice("ab🙂가́\n") for _ in range(rng.randrange(1, 18)))
                def pos(i):
                    if unit == "codepoint":
                        return i
                    if unit == "utf8-byte":
                        return len(src[:i].encode("utf-8"))
                    return len(src[:i].encode("utf-16-le")) // 2
                covered = [0] * pos(len(src))
                spans = []
                for _ in range(rng.randrange(0, 12)):
                    a = rng.randrange(len(src)); b = rng.randrange(a + 1, len(src) + 1)
                    lo, hi = pos(a), pos(b)
                    spans.append((lo, hi, src[a:b]))
                    for k in range(lo, hi):
                        covered[k] += 1
                report = ca.audit(payload(source=src, unit=unit, mode="partial", chunks=spans))
                self.assertTrue(report["passed"])
                self.assertEqual(report["coverage"]["covered"], sum(k >= 1 for k in covered))
                self.assertEqual(report["coverage"]["overlap"], sum(k >= 2 for k in covered))
                self.assertEqual(report["coverage"]["uncovered"], sum(k == 0 for k in covered))
                for k, expected in enumerate(covered):
                    self.assertEqual(any(a <= k < b for a,b in report["coverage"]["gaps"]), expected == 0)
                    self.assertEqual(any(a <= k < b for a,b in report["coverage"]["overlaps"]), expected >= 2)

    def test_cli_usage_errors_are_reason_only(self):
        expected = {"schema": "rag-chunk-source-audit/v0.1", "error": "invalid_cli_usage"}
        synthetic = "SYNTHETIC-PRIVATE-PATH-ARG"
        for args in [[], ["-", synthetic], ["--unknown-" + synthetic],
                     [synthetic, "another-" + synthetic], ["--"]]:
            with self.subTest(shape=len(args)):
                proc = subprocess.run([sys.executable, "-B", str(ROOT/"chunk_audit.py"), *args],
                                      input=b"", capture_output=True)
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(json.loads(proc.stdout), expected)
                self.assertEqual(proc.stderr, b"")
                self.assertNotIn(synthetic.encode(), proc.stdout + proc.stderr)
                self.assertNotIn(str(ROOT).encode(), proc.stdout + proc.stderr)
        help_result = subprocess.run([sys.executable, "-B", str(ROOT/"chunk_audit.py"), "--help"],
                                     capture_output=True)
        self.assertEqual(help_result.returncode, 0)
        self.assertNotIn(str(ROOT).encode(), help_result.stdout + help_result.stderr)

    def test_cli_exit_codes_and_stable_json(self):
        good = payload(source="A", chunks=[(0, 1, "A")])
        def run(data):
            return subprocess.run([sys.executable, "-B", str(ROOT/"chunk_audit.py"), "-"],
                                  input=data, capture_output=True)
        data = json.dumps(good).encode()
        a = run(data); b = run(data)
        self.assertEqual(a.returncode, 0)
        self.assertEqual(a.stdout, b.stdout)
        self.assertFalse(a.stderr)
        self.assertEqual(run(json.dumps(payload(source="A")).encode()).returncode, 1)
        bad = run(b'{"source":"secret","source":"duplicate"}')
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(json.loads(bad.stdout)["error"], "duplicate_json_key")
        self.assertNotIn(b"secret", bad.stdout + bad.stderr)


if __name__ == "__main__":
    unittest.main()
