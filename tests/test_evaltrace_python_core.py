#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""12-Test Python 3.10+ (-O -B -W error, 0 ast.Assert) Suite for EvalTrace-MCP
Python AST Evaluator (ET-AST-01..08), Murphy Brier/ECE/Wilson/McNemar Math,
and Deterministic Pure-ASCII Proposal + CV PDF Parity.
"""

from __future__ import annotations

import ast
import pathlib
import sys
import unittest

STAGE_DIR = pathlib.Path(__file__).resolve().parent.parent
PY_CORE = STAGE_DIR / "python_core"
if str(PY_CORE) not in sys.path:
    sys.path.insert(0, str(PY_CORE))

import evaltrace_ast_and_stats as core  # noqa: E402
import generate_iliad_pdfs as pdfs  # noqa: E402


class TestEvalTracePythonCore(unittest.TestCase):
    def test_01_leaky_fixture_triggers_all_8_python_ast_invariants(self) -> None:
        src = (STAGE_DIR / "fixtures" / "sample_leaky_eval_harness.py").read_text(encoding="ascii")
        res = core.audit_python_eval_harness_ast(src, "sample_leaky_eval_harness.py")
        expected = [f"ET-AST-0{i}" for i in range(1, 9)]
        self.assertEqual(res["triggered_rules"], expected)
        self.assertEqual(res["findings_count"], 9)
        self.assertFalse(res["pass"])
        self.assertEqual(res["score"], 0)

    def test_02_hardened_fixture_passes_with_zero_findings_and_100_score(self) -> None:
        src = (STAGE_DIR / "fixtures" / "sample_hardened_eval_harness.py").read_text(encoding="ascii")
        res = core.audit_python_eval_harness_ast(src, "sample_hardened_eval_harness.py")
        self.assertEqual(res["triggered_rules"], [])
        self.assertEqual(res["findings_count"], 0)
        self.assertTrue(res["pass"])
        self.assertEqual(res["score"], 100)

    def test_03_exact_murphy_brier_decomposition_and_ece_unit_fixtures(self) -> None:
        res = core.run_calibration_math_unit_fixtures()
        self.assertTrue(res["all_checks_passed"], msg=str(res["checks"]))
        self.assertLess(res["calibrated_fixture"]["murphy_identity_abs_error"], 1e-9)
        self.assertEqual(res["calibrated_fixture"]["murphy_reliability"], 0.0)
        self.assertEqual(res["calibrated_fixture"]["ece"], 0.0)
        self.assertGreater(res["overconfident_fixture"]["murphy_reliability"], 0.20)

    def test_04_exact_wilson_95_ci_bounds_and_invalid_inputs(self) -> None:
        ci = core.wilson_ci_95(80, 100)
        self.assertEqual(ci["proportion"], 0.8)
        self.assertGreater(ci["ci95_low"], 0.70)
        self.assertLess(ci["ci95_low"], 0.72)
        self.assertGreater(ci["ci95_high"], 0.86)
        self.assertLess(ci["ci95_high"], 0.88)
        with self.assertRaises(ValueError):
            core.wilson_ci_95(5, 0)
        with self.assertRaises(ValueError):
            core.wilson_ci_95(11, 10)

    def test_05_paired_perturbation_gap_bootstrap_is_bit_deterministic(self) -> None:
        rows = (
            [{"orig_correct": 1, "pert_correct": 1}] * 6
            + [{"orig_correct": 1, "pert_correct": 0}] * 12
            + [{"orig_correct": 0, "pert_correct": 0}] * 2
        )
        a = core.compute_perturbation_gap(rows, bootstrap_resamples=500, seed=42)
        b = core.compute_perturbation_gap(rows, bootstrap_resamples=500, seed=42)
        self.assertEqual(a, b)
        self.assertEqual(a["delta_pert"], 0.6)
        self.assertLess(a["mcnemar_p_value"], 0.005)
        self.assertGreater(a["delta_pert_bootstrap_ci95"][0], 0.3)

    def test_06_proposal_2page_pdf_matches_disk_bit_for_bit_and_pure_ascii(self) -> None:
        gen_bytes, meta = pdfs.build_iliad_2page_proposal_pdf_bytes()
        disk_bytes = (STAGE_DIR / "public" / "EvalTrace_MCP_Iliad_Research_Proposal.pdf").read_bytes()
        self.assertEqual(disk_bytes, gen_bytes)
        self.assertEqual(meta["pages"], 2)
        ver = pdfs.verify_pdf_purity_and_pages(
            disk_bytes,
            expected_pages=2,
            required_phrases=("EvalTrace-MCP", "Falsification Rule F1", "$35,000 USD", "CAL-FIX-01..06"),
        )
        self.assertTrue(ver["ok"], msg=str(ver["reasons"]))
        self.assertTrue(ver["pure_ascii_no_mojibake_ok"])
        self.assertTrue(ver["zero_out_of_scope_ok"])

    def test_07_cv_1page_pdf_matches_disk_bit_for_bit_and_pure_ascii(self) -> None:
        gen_bytes, meta = pdfs.build_1page_research_cv_pdf_bytes()
        disk_bytes = (STAGE_DIR / "public" / "Nguyen_Quang_Huy_AI_Safety_Research_CV.pdf").read_bytes()
        self.assertEqual(disk_bytes, gen_bytes)
        self.assertEqual(meta["pages"], 1)
        ver = pdfs.verify_pdf_purity_and_pages(
            disk_bytes,
            expected_pages=1,
            required_phrases=("Nguyen Quang Huy", "EvalTrace-MCP", "duongynhi000005@gmail.com"),
        )
        self.assertTrue(ver["ok"], msg=str(ver["reasons"]))
        self.assertTrue(ver["pure_ascii_no_mojibake_ok"])
        self.assertTrue(ver["zero_out_of_scope_ok"])

    def test_08_pdf_verifier_rejects_mojibake_wrong_pages_and_out_of_scope_terms(self) -> None:
        good_cv, _ = pdfs.build_1page_research_cv_pdf_bytes()

        moji = good_cv.replace(b"Vietnam", b"Viet\xe2\x80\x94nm")
        r1 = pdfs.verify_pdf_purity_and_pages(moji, expected_pages=1, required_phrases=("Nguyen Quang Huy",))
        self.assertFalse(r1["ok"])
        self.assertTrue(any("PDF_NON_ASCII_MOJIBAKE_RISK" in e for e in r1["reasons"]))

        wrong_pg = good_cv.replace(b"/Count 1", b"/Count 2")
        r2 = pdfs.verify_pdf_purity_and_pages(wrong_pg, expected_pages=1, required_phrases=("Nguyen Quang Huy",))
        self.assertFalse(r2["ok"])
        self.assertTrue(any("PDF_PAGE_COUNT_MISMATCH" in e for e in r2["reasons"]))

        oos = good_cv.replace(b"Vietnam", b"DeFiWeb")
        r3 = pdfs.verify_pdf_purity_and_pages(
            good_cv.replace(b"Vietnam", b"DeFi AI"),
            expected_pages=1,
            required_phrases=("Nguyen Quang Huy",),
        )
        self.assertFalse(r3["ok"])
        self.assertTrue(any("PDF_OUT_OF_SCOPE_CONTAMINATION" in e for e in r3["reasons"]))
        self.assertTrue(r3["pure_ascii_no_mojibake_ok"])
        self.assertTrue(oos is not None)

    def test_09_invalid_python_syntax_and_oversized_source_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            core.audit_python_eval_harness_ast("def broken(:\n  pass\n")
        with self.assertRaises(ValueError):
            core.audit_python_eval_harness_ast("x = 1\n" * 20000)

    def test_10_invalid_calibration_and_perturbation_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            core.compute_calibration_decomposition([{"prob": 1.2, "label": 1}])
        with self.assertRaises(ValueError):
            core.compute_calibration_decomposition([{"prob": 0.5, "label": 2}])
        with self.assertRaises(ValueError):
            core.compute_perturbation_gap([{"orig_correct": 2, "pert_correct": 0}])

    def test_11_python_core_and_tests_have_zero_ast_assert_and_zero_bare_except(self) -> None:
        py_targets = (
            STAGE_DIR / "python_core" / "evaltrace_ast_and_stats.py",
            STAGE_DIR / "python_core" / "generate_iliad_pdfs.py",
            STAGE_DIR / "tests" / "test_evaltrace_python_core.py",
        )
        for p in py_targets:
            raw = p.read_bytes()
            self.assertNotIn(b"\r\n", raw, msg=f"CRLF in {p.name}")
            self.assertTrue(all(b <= 127 for b in raw), msg=f"Non-ASCII in {p.name}")
            tree = ast.parse(raw.decode("ascii"), filename=p.name)
            for node in ast.walk(tree):
                self.assertFalse(isinstance(node, ast.Assert), msg=f"ast.Assert in {p.name}")
                if isinstance(node, ast.ExceptHandler):
                    self.assertIsNotNone(node.type, msg=f"bare except in {p.name}")

    def test_12_ast_rules_catalog_has_exact_8_distinct_invariants(self) -> None:
        ids = [r["id"] for r in core.AST_RULES]
        self.assertEqual(ids, [f"ET-AST-0{i}" for i in range(1, 9)])


if __name__ == "__main__":
    unittest.main()
