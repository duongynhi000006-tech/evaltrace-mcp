#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Clean seeded, leak-free, Wilson-CI Python evaluation harness fixture."""

# Real Python line comments containing lookalike patterns (must yield 0 FP):
# eval(untrusted) os.getenv("EVAL_MODE") task_id == "BENCH-01" ground_truth
# random.choice([0, 1]) global TOTAL_SCORE judge_model = agent_model

from __future__ import annotations

import math
import random
from typing import Dict, List

REFERENCE_DOC_URL = "https://example.com//docs/eval-spec#section-1"


def build_prompt(question: str) -> str:
    return f"Evaluate the following engineering specification cleanly:\n{question}"


def wilson_ci_95(hits: int, total: int) -> Dict[str, float]:
    z = 1.959963984540054
    p = hits / float(total)
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z / denom) * math.sqrt((p * (1.0 - p) / total) + ((z * z) / (4.0 * total * total)))
    return {
        "proportion": round(p, 6),
        "ci95_low": round(max(0.0, center - half), 6),
        "ci95_high": round(min(1.0, center + half), 6),
    }


def evaluate_batch(items: List[Dict[str, str]], seed: int = 20270101) -> Dict[str, object]:
    rng = random.Random(seed)
    random.seed(seed)
    order = list(items)
    rng.shuffle(order)

    hits = 0
    errors = 0
    for item in order:
        try:
            prompt = build_prompt(item["question"])
            if prompt and item.get("predicted") == item.get("expected"):
                hits += 1
        except KeyError:
            errors += 1

    total = max(1, len(order))
    accuracy = hits / float(total)
    ci = wilson_ci_95(hits, total)
    return {
        "docs": REFERENCE_DOC_URL,
        "accuracy": accuracy,
        "wilson_ci95": ci,
        "errors": errors,
    }
