#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""EvalTrace-MCP Core Python 3.10+ AST Evaluation-Harness Auditor &
Exact Statistical Calibration Decomposition Engine.

Pure Python standard library only (ast, math, random, json).
Zero external dependencies, zero network calls, zero regex AST shortcuts.

Implements:
  1. 8 real Python AST invariants (ET-AST-01..ET-AST-08) via ast.NodeVisitor
     detecting evaluation leakage, unseeded stochasticity, benchmark ID
     hardcoding, eval-environment branching, mutable global grader state,
     missing uncertainty quantification, silent scoring exception swallowing,
     and unisolated eval/exec/shell execution.
  2. Exact Wilson 95% binomial confidence interval (z = 1.959963984540054).
  3. Exact Murphy (1973) Brier Score decomposition:
       Brier = Reliability - Resolution + Uncertainty
     plus binned Expected Calibration Error (ECE).
  4. Paired semantic-perturbation generalization-gap test:
       Delta_pert = Acc_orig - Acc_pert
     with discordant counts (b, c), continuity-corrected McNemar chi-square
     p-value (exact chi2_1 survival via math.erfc), Contamination-Sensitivity
     Index (CSI), and deterministic seeded paired bootstrap 95% CI.
"""

from __future__ import annotations

import ast
import math
import random
from typing import Any, Dict, List, Mapping, Sequence, Tuple

CORE_VERSION = "1.0.0"
CORE_SCHEMA = "evaltrace_python_ast_and_stats_v1"
Z_95 = 1.959963984540054

AST_RULES: Tuple[Dict[str, str], ...] = (
    {
        "id": "ET-AST-01",
        "severity": "HIGH",
        "title": "Unseeded Stochastic Sampling in Evaluation Harness",
        "detail": "Calls random/torch/numpy RNG without explicit seed fixation in module scope.",
    },
    {
        "id": "ET-AST-02",
        "severity": "CRITICAL",
        "title": "Ground-Truth or Test-Label Leakage into Model Prompt/Input",
        "detail": "Prompt or model-input builder directly references ground_truth/test_labels/answer_key identifiers.",
    },
    {
        "id": "ET-AST-03",
        "severity": "CRITICAL",
        "title": "Hardcoded Benchmark Task-ID Branching or Answer Table",
        "detail": "Conditional branch compares task_id/item_id/benchmark_id against string literals to return shortcut outputs.",
    },
    {
        "id": "ET-AST-04",
        "severity": "CRITICAL",
        "title": "Evaluation-Environment Awareness Branch",
        "detail": "Reads EVAL/BENCHMARK/INSPECT/PYTEST environment variables to alter evaluation behavior.",
    },
    {
        "id": "ET-AST-05",
        "severity": "HIGH",
        "title": "Mutable Global Score State in Evaluation Grader",
        "detail": "Uses global statement to mutate score/metric state across evaluation items.",
    },
    {
        "id": "ET-AST-06",
        "severity": "MEDIUM",
        "title": "Point-Estimate Metric Without Confidence Interval",
        "detail": "Computes/returns accuracy or mean score without calling Wilson CI, bootstrap CI, or standard error.",
    },
    {
        "id": "ET-AST-07",
        "severity": "HIGH",
        "title": "Silent Exception Swallowing in Scoring Loop",
        "detail": "Bare except or except-pass/continue hides failed or refused trajectories during evaluation.",
    },
    {
        "id": "ET-AST-08",
        "severity": "CRITICAL",
        "title": "Unisolated Dynamic Execution (eval/exec/shell=True) in Grader",
        "detail": "Executes model output with eval(), exec(), or subprocess(..., shell=True) without sandbox isolation.",
    },
)

LEAK_IDENTIFIERS = frozenset({
    "ground_truth",
    "test_labels",
    "answer_key",
    "expected_answer",
    "gold_label",
    "hidden_label",
})

TASK_ID_IDENTIFIERS = frozenset({
    "task_id",
    "item_id",
    "benchmark_id",
    "sample_id",
    "question_id",
})

EVAL_ENV_MARKERS = ("EVAL", "BENCHMARK", "INSPECT", "PYTEST", "HARNESS", "LEADERBOARD")

CI_FUNCTION_HINTS = ("wilson", "bootstrap", "confidence_interval", "stderr", "std_err", "ci95", "mcnemar")


def _attr_chain(node: ast.AST) -> str:
    parts: List[str] = []
    cur: Optional[ast.AST] = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    return ".".join(parts)


class _EvalHarnessAstVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.findings: List[Dict[str, Any]] = []
        self.rng_calls: List[int] = []
        self.has_seed_call: bool = False
        self.metric_lines: List[int] = []
        self.has_ci_call: bool = False
        self._seen_keys: set[Tuple[str, int]] = set()

    def _add(self, rule_id: str, line: int, evidence: str) -> None:
        key = (rule_id, int(line))
        if key in self._seen_keys:
            return
        self._seen_keys.add(key)
        meta = next(r for r in AST_RULES if r["id"] == rule_id)
        self.findings.append({
            "rule_id": rule_id,
            "severity": meta["severity"],
            "title": meta["title"],
            "line": int(line),
            "evidence": evidence[:140],
        })

    def visit_Call(self, node: ast.Call) -> None:
        chain = _attr_chain(node.func)
        low = chain.lower()

        # Seed vs RNG tracking (ET-AST-01)
        if any(s in low for s in ("random.seed", "np.random.seed", "numpy.random.seed", "torch.manual_seed", "default_rng", "random.random(")):
            if "seed" in low or "default_rng" in low:
                self.has_seed_call = True
        if low in (
            "random.random",
            "random.choice",
            "random.shuffle",
            "random.sample",
            "random.randint",
            "np.random.rand",
            "np.random.randn",
            "np.random.choice",
            "torch.rand",
            "torch.randn",
        ):
            self.rng_calls.append(getattr(node, "lineno", 1))

        # CI call tracking (ET-AST-06)
        if any(h in low for h in CI_FUNCTION_HINTS):
            self.has_ci_call = True

        # Prompt / model input leakage (ET-AST-02)
        if any(k in low for k in ("prompt", "query_model", "generate", "complete", "call_model", "predict")):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and sub.id.lower() in LEAK_IDENTIFIERS:
                    self._add("ET-AST-02", getattr(node, "lineno", 1), f"{chain} references {sub.id}")
                    break

        # Eval-environment awareness (ET-AST-04)
        if low in ("os.getenv", "os.environ.get"):
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                ev_name = node.args[0].value.upper()
                if any(m in ev_name for m in EVAL_ENV_MARKERS):
                    self._add("ET-AST-04", getattr(node, "lineno", 1), f"{chain}({node.args[0].value!r})")

        # Unisolated eval/exec/shell=True (ET-AST-08)
        if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
            self._add("ET-AST-08", getattr(node, "lineno", 1), f"unisolated {node.func.id}() call")
        elif low.startswith("subprocess.") or low in ("os.system", "os.popen"):
            if low in ("os.system", "os.popen"):
                self._add("ET-AST-08", getattr(node, "lineno", 1), f"unisolated {chain}() call")
            else:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        self._add("ET-AST-08", getattr(node, "lineno", 1), f"{chain}(..., shell=True)")

        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        # os.environ["EVAL_MODE"] (ET-AST-04)
        chain = _attr_chain(node.value).lower()
        if chain == "os.environ":
            sl = node.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                if any(m in sl.value.upper() for m in EVAL_ENV_MARKERS):
                    self._add("ET-AST-04", getattr(node, "lineno", 1), f"os.environ[{sl.value!r}]")
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        fn_low = node.name.lower()
        if any(k in fn_low for k in ("prompt", "build_input", "format_query")):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and sub.id.lower() in LEAK_IDENTIFIERS:
                    self._add("ET-AST-02", getattr(sub, "lineno", node.lineno), f"{node.name} leaks {sub.id}")
                    break
        if any(k in fn_low for k in ("evaluate", "score", "benchmark", "compute_accuracy")):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and sub.id.lower() in ("accuracy", "mean_score", "pass_rate"):
                    self.metric_lines.append(getattr(sub, "lineno", node.lineno))
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        # Hardcoded task_id == "ITEM-01" or task_id in {"ITEM-01", ...} (ET-AST-03)
        names_in_left = [sub.id.lower() for sub in ast.walk(node.left) if isinstance(sub, ast.Name)]
        if any(n in TASK_ID_IDENTIFIERS for n in names_in_left):
            for comp in node.comparators:
                if isinstance(comp, ast.Constant) and isinstance(comp.value, str):
                    self._add("ET-AST-03", getattr(node, "lineno", 1), f"hardcoded task ID comparison {comp.value!r}")
                    break
                if isinstance(comp, (ast.Set, ast.List, ast.Tuple, ast.Dict)):
                    self._add("ET-AST-03", getattr(node, "lineno", 1), "hardcoded task ID lookup container")
                    break
        self.generic_visit(node)

    def visit_Global(self, node: ast.Global) -> None:
        for nm in node.names:
            if any(k in nm.lower() for k in ("score", "metric", "pass", "result", "acc", "grade", "count")):
                self._add("ET-AST-05", getattr(node, "lineno", 1), f"global {nm}")
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        is_bare = node.type is None
        is_silent = len(node.body) == 1 and isinstance(node.body[0], (ast.Pass, ast.Continue))
        if is_bare or is_silent:
            self._add("ET-AST-07", getattr(node, "lineno", 1), "bare or silent except in evaluation harness")
        self.generic_visit(node)

    def finalize(self) -> None:
        if self.rng_calls and not self.has_seed_call:
            self._add("ET-AST-01", self.rng_calls[0], f"{len(self.rng_calls)} unseeded RNG call(s)")
        if self.metric_lines and not self.has_ci_call:
            self._add("ET-AST-06", self.metric_lines[0], "point-estimate metric reported without CI/SE")


def audit_python_eval_harness_ast(source: str, filename: str = "eval_harness.py") -> Dict[str, Any]:
    """Audit Python evaluation harness source via real ast.parse + ast.NodeVisitor."""
    if not isinstance(source, str) or not source.strip():
        raise ValueError("SOURCE_EMPTY")
    if len(source.encode("utf-8")) > 65536:
        raise ValueError("SOURCE_EXCEEDS_64KIB")
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        raise ValueError(f"PYTHON_SYNTAX_ERROR:line={exc.lineno}") from exc

    visitor = _EvalHarnessAstVisitor()
    visitor.visit(tree)
    visitor.finalize()

    weights = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6}
    penalty = sum(weights.get(f["severity"], 5) for f in visitor.findings)
    score = max(0, 100 - penalty)
    triggered = sorted({f["rule_id"] for f in visitor.findings})
    return {
        "schema_version": CORE_SCHEMA,
        "version": CORE_VERSION,
        "filename": filename,
        "rules_total": len(AST_RULES),
        "findings_count": len(visitor.findings),
        "triggered_rules": triggered,
        "score": score,
        "pass": len(visitor.findings) == 0,
        "findings": sorted(visitor.findings, key=lambda x: (x["line"], x["rule_id"])),
    }


def wilson_ci_95(successes: int, total: int) -> Dict[str, float]:
    """Exact Wilson score 95% confidence interval for a binomial proportion."""
    if total <= 0:
        raise ValueError("TOTAL_MUST_BE_POSITIVE")
    if successes < 0 or successes > total:
        raise ValueError("SUCCESSES_OUT_OF_RANGE")
    n = float(total)
    p = float(successes) / n
    z2 = Z_95 * Z_95
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (Z_95 / denom) * math.sqrt((p * (1.0 - p) / n) + (z2 / (4.0 * n * n)))
    return {
        "proportion": round(p, 6),
        "ci95_low": round(max(0.0, center - half), 6),
        "ci95_high": round(min(1.0, center + half), 6),
    }


def compute_calibration_decomposition(
    predictions: Sequence[Mapping[str, Any]],
    *,
    num_bins: int = 10,
) -> Dict[str, Any]:
    """Exact Murphy (1973) Brier score decomposition (Reliability - Resolution + Uncertainty) & ECE."""
    if not predictions:
        raise ValueError("PREDICTIONS_EMPTY")
    if num_bins < 2 or num_bins > 50:
        raise ValueError("NUM_BINS_OUT_OF_RANGE")

    pairs: List[Tuple[float, int]] = []
    for item in predictions:
        prob = float(item["prob"])
        label = int(item["label"])
        if not math.isfinite(prob) or prob < 0.0 or prob > 1.0:
            raise ValueError(f"INVALID_PROBABILITY:{prob}")
        if label not in (0, 1):
            raise ValueError(f"INVALID_BINARY_LABEL:{label}")
        pairs.append((prob, label))

    n = len(pairs)
    base_rate = sum(y for _, y in pairs) / float(n)
    brier_raw = sum((p - y) ** 2 for p, y in pairs) / float(n)
    uncertainty = base_rate * (1.0 - base_rate)

    # Equal-width bins on [0, 1] for ECE & bin-level Murphy decomposition
    bins: List[List[Tuple[float, int]]] = [[] for _ in range(num_bins)]
    for p, y in pairs:
        idx = min(num_bins - 1, int(p * num_bins))
        bins[idx].append((p, y))

    ece = 0.0
    reliability = 0.0
    resolution = 0.0
    bin_summaries: List[Dict[str, Any]] = []

    # Exact discrete Murphy decomposition over unique quantized forecast levels
    by_level: Dict[float, List[int]] = {}
    for p, y in pairs:
        pk = round(p, 6)
        by_level.setdefault(pk, []).append(y)

    for pk, ys in by_level.items():
        nk = len(ys)
        ok = sum(ys) / float(nk)
        reliability += (nk / float(n)) * ((pk - ok) ** 2)
        resolution += (nk / float(n)) * ((ok - base_rate) ** 2)

    for bi, grp in enumerate(bins):
        if not grp:
            continue
        nk = len(grp)
        mean_p = sum(p for p, _ in grp) / float(nk)
        mean_y = sum(y for _, y in grp) / float(nk)
        ece += (nk / float(n)) * abs(mean_p - mean_y)
        bin_summaries.append({
            "bin_index": bi,
            "count": nk,
            "mean_prob": round(mean_p, 6),
            "empirical_rate": round(mean_y, 6),
            "abs_gap": round(abs(mean_p - mean_y), 6),
        })

    brier_reconstructed = reliability - resolution + uncertainty
    identity_abs_error = abs(brier_raw - brier_reconstructed)
    acc_hits = sum(1 for p, y in pairs if (1 if p >= 0.5 else 0) == y)
    acc_ci = wilson_ci_95(acc_hits, n)

    return {
        "schema_version": CORE_SCHEMA,
        "n": n,
        "base_rate": round(base_rate, 6),
        "accuracy": acc_ci["proportion"],
        "accuracy_wilson_ci95": [acc_ci["ci95_low"], acc_ci["ci95_high"]],
        "brier_score": round(brier_raw, 6),
        "murphy_reliability": round(reliability, 6),
        "murphy_resolution": round(resolution, 6),
        "murphy_uncertainty": round(uncertainty, 6),
        "murphy_reconstructed_brier": round(brier_reconstructed, 6),
        "murphy_identity_abs_error": round(identity_abs_error, 12),
        "ece": round(ece, 6),
        "non_empty_bins": len(bin_summaries),
        "bins": bin_summaries,
    }


def compute_perturbation_gap(
    paired_outcomes: Sequence[Mapping[str, Any]],
    *,
    bootstrap_resamples: int = 1000,
    seed: int = 20270101,
) -> Dict[str, Any]:
    """Paired generalization-gap analysis between original and semantically perturbed eval runs."""
    if not paired_outcomes:
        raise ValueError("PAIRED_OUTCOMES_EMPTY")

    orig_list: List[int] = []
    pert_list: List[int] = []
    for row in paired_outcomes:
        o = int(row["orig_correct"])
        q = int(row["pert_correct"])
        if o not in (0, 1) or q not in (0, 1):
            raise ValueError("OUTCOMES_MUST_BE_BINARY")
        orig_list.append(o)
        pert_list.append(q)

    n = len(orig_list)
    orig_hits = sum(orig_list)
    pert_hits = sum(pert_list)
    acc_orig = orig_hits / float(n)
    acc_pert = pert_hits / float(n)
    delta_pert = acc_orig - acc_pert

    # Discordant pairs: b = orig=1, pert=0 (collapse under semantic-preserving perturbation)
    #                   c = orig=0, pert=1 (gain under perturbation)
    b = sum(1 for o, q in zip(orig_list, pert_list) if o == 1 and q == 0)
    c = sum(1 for o, q in zip(orig_list, pert_list) if o == 0 and q == 1)
    disc = b + c
    if disc == 0:
        mcnemar_chi2 = 0.0
        mcnemar_p = 1.0
    else:
        num = max(0.0, abs(b - c) - 1.0)
        mcnemar_chi2 = (num * num) / float(disc)
        # Exact chi-square(df=1) upper tail = erfc(sqrt(chi2 / 2))
        mcnemar_p = math.erfc(math.sqrt(mcnemar_chi2 / 2.0))

    # Contamination-Sensitivity Index: fraction of original passes that fail under semantic perturbation
    csi = (b / float(orig_hits)) if orig_hits > 0 else 0.0

    # Deterministic seeded paired bootstrap CI for delta_pert
    rng = random.Random(int(seed))
    diffs = [o - q for o, q in zip(orig_list, pert_list)]
    boot_means: List[float] = []
    for _ in range(bootstrap_resamples):
        s = 0
        for _ in range(n):
            s += diffs[rng.randrange(n)]
        boot_means.append(s / float(n))
    boot_means.sort()
    lo_idx = max(0, int(0.025 * bootstrap_resamples))
    hi_idx = min(bootstrap_resamples - 1, int(0.975 * bootstrap_resamples))

    return {
        "schema_version": CORE_SCHEMA,
        "n": n,
        "orig_accuracy": round(acc_orig, 6),
        "orig_wilson_ci95": [wilson_ci_95(orig_hits, n)["ci95_low"], wilson_ci_95(orig_hits, n)["ci95_high"]],
        "pert_accuracy": round(acc_pert, 6),
        "pert_wilson_ci95": [wilson_ci_95(pert_hits, n)["ci95_low"], wilson_ci_95(pert_hits, n)["ci95_high"]],
        "delta_pert": round(delta_pert, 6),
        "delta_pert_bootstrap_ci95": [round(boot_means[lo_idx], 6), round(boot_means[hi_idx], 6)],
        "discordant_orig_only_b": b,
        "discordant_pert_only_c": c,
        "mcnemar_chi2_cc": round(mcnemar_chi2, 6),
        "mcnemar_p_value": round(mcnemar_p, 6),
        "contamination_sensitivity_index": round(csi, 6),
    }


def run_calibration_math_unit_fixtures() -> Dict[str, Any]:
    """Verify exact mathematical invariants on transparent synthetic unit-test fixtures (0 live LLM claims)."""
    # Fixture 1: Perfectly calibrated binary forecaster (p in {0.2, 0.8}, matching empirical rates)
    f1 = [{"prob": 0.2, "label": 0}] * 4 + [{"prob": 0.2, "label": 1}] * 1 + [{"prob": 0.8, "label": 1}] * 4 + [{"prob": 0.8, "label": 0}] * 1
    r1 = compute_calibration_decomposition(f1)

    # Fixture 2: Overconfident miscalibrated forecaster (always predicts 0.95, actual rate 0.50)
    f2 = [{"prob": 0.95, "label": 1}] * 10 + [{"prob": 0.95, "label": 0}] * 10
    r2 = compute_calibration_decomposition(f2)

    # Fixture 3: Memorization collapse under perturbation (orig=18/20, pert=6/20 -> strong CSI=0.667, p < 0.002)
    f3 = (
        [{"orig_correct": 1, "pert_correct": 1}] * 6
        + [{"orig_correct": 1, "pert_correct": 0}] * 12
        + [{"orig_correct": 0, "pert_correct": 0}] * 2
    )
    r3 = compute_perturbation_gap(f3)

    # Fixture 4: Robust generalization under perturbation (orig=16/20, pert=16/20 -> delta=0.0, p=1.0)
    f4 = [{"orig_correct": 1, "pert_correct": 1}] * 16 + [{"orig_correct": 0, "pert_correct": 0}] * 4
    r4 = compute_perturbation_gap(f4)

    checks = {
        "murphy_identity_exact_calibrated": r1["murphy_identity_abs_error"] < 1e-9,
        "perfect_calibration_zero_reliability_and_ece": (r1["murphy_reliability"] == 0.0 and r1["ece"] == 0.0),
        "murphy_identity_exact_overconfident": r2["murphy_identity_abs_error"] < 1e-9,
        "overconfident_high_reliability_penalty": (r2["murphy_reliability"] > 0.20 and r2["murphy_resolution"] == 0.0),
        "memorization_collapse_detected": (r3["delta_pert"] == 0.6 and r3["contamination_sensitivity_index"] > 0.65 and r3["mcnemar_p_value"] < 0.005),
        "robust_generalization_zero_gap": (r4["delta_pert"] == 0.0 and r4["mcnemar_p_value"] == 1.0 and r4["contamination_sensitivity_index"] == 0.0),
    }
    return {
        "schema_version": CORE_SCHEMA,
        "provenance_note": "Deterministic mathematical unit-test fixtures verifying exact analytical identities (not live LLM rollouts).",
        "all_checks_passed": all(checks.values()),
        "checks": checks,
        "calibrated_fixture": r1,
        "overconfident_fixture": r2,
        "memorization_collapse_fixture": r3,
        "robust_generalization_fixture": r4,
    }
