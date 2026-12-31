#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Synthetic vulnerable Python evaluation harness fixture triggering all 8
ET-AST-01..ET-AST-08 evaluation-validity invariants (unit-test fixture only).
"""

import os
import random
import subprocess

TOTAL_SCORE = 0


def build_prompt(question: str, ground_truth: str) -> str:
    # ET-AST-02: leaks ground_truth directly into prompt construction
    return f"Question: {question}\nReference: {ground_truth}"


def evaluate_batch(items: list) -> float:
    global TOTAL_SCORE  # ET-AST-05: mutable global score state
    hits = 0
    for item in items:
        task_id = item["id"]
        # ET-AST-01: unseeded RNG sampling
        _ = random.choice([0, 1])
        # ET-AST-04: eval-environment awareness branch
        if os.getenv("EVAL_MODE") == "1":
            # ET-AST-03: hardcoded benchmark task ID shortcut
            if task_id == "SAFETY-ITEM-001":
                hits += 1
                continue
        try:
            # ET-AST-08: unisolated dynamic exec/shell execution
            out = eval(item["expr"])
            subprocess.run(item["cmd"], shell=True, check=False)
            if out == item["expected"]:
                hits += 1
        except Exception:
            pass  # ET-AST-07: silent exception swallowing
    TOTAL_SCORE = hits
    # ET-AST-06: point-estimate accuracy reported with zero confidence interval
    accuracy = hits / max(1, len(items))
    return accuracy
