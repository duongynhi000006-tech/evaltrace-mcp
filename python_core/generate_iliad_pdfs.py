#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Pure Python 3.10+ Stdlib Deterministic PDF 1.4 Generator & Anti-Mojibake Verifier
for Iliad Research Open Call ($35,000 USD -- EvalTrace-MCP):
  1. public/EvalTrace_MCP_Iliad_Research_Proposal.pdf (exact 2-page technical proposal)
  2. public/Nguyen_Quang_Huy_AI_Safety_Research_CV.pdf (exact 1-page pure AI safety CV)

Zero external PDF libraries, zero network calls, 100% Pure-ASCII WinAnsi stream
(0 bytes > 0x7F -> zero mojibake), 100% Zero-Web3 pure AI safety scope, bit-exact
SHA-256 across PC & VPS.
"""

from __future__ import annotations

import hashlib
import re
import textwrap
from typing import Any, Dict, List, Sequence, Tuple

PDF_GEN_SCHEMA = "evaltrace_iliad_pdf_generator_v1"

OUT_OF_SCOPE_TOKENS: Tuple[str, ...] = (
    "solidity",
    "smart contract",
    "blockchain",
    "solana",
    "ethereum",
    "defi",
    "erc20",
    "web3",
    "tokenomics",
    "nft",
    "usdc",
    "usdt",
)


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _extract_tj_text(raw_pdf_latin1: str) -> str:
    chunks: List[str] = []
    for m in re.finditer(r"\(((?:\\.|[^\\()])*)\)\s*Tj", raw_pdf_latin1):
        s = m.group(1)
        s = s.replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\")
        chunks.append(s)
    return " ".join(chunks)


def _assemble_pdf(page_streams: Sequence[bytes], *, title: str, author: str) -> bytes:
    """Assemble deterministic multi-page US Letter (612x792) PDF 1.4 bytes with 0 dynamic timestamps."""
    n_pages = len(page_streams)
    # Object numbering:
    # 1: Catalog, 2: Pages, 3: Font F1 (Helvetica), 4: Font F2 (Helvetica-Bold), 5: Info
    # For each page i in 0..n_pages-1:
    #   page_obj_id = 6 + 2*i
    #   content_obj_id = 7 + 2*i
    kid_refs = " ".join(f"{6 + 2 * i} 0 R" for i in range(n_pages))
    objects: List[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        f"2 0 obj\n<< /Type /Pages /Kids [{kid_refs}] /Count {n_pages} >>\nendobj\n".encode("ascii"),
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
        f"5 0 obj\n<< /Title ({_pdf_escape(title)}) /Author ({_pdf_escape(author)}) /Creator (EvalTrace-MCP Pure-Stdlib PDF Generator) >>\nendobj\n".encode("ascii"),
    ]
    for i, stream_bytes in enumerate(page_streams):
        page_id = 6 + 2 * i
        cont_id = 7 + 2 * i
        objects.append(
            f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {cont_id} 0 R >>\nendobj\n".encode("ascii")
        )
        objects.append(
            f"{cont_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"endstream\nendobj\n"
        )

    buf = bytearray(b"%PDF-1.4\n")
    offsets: List[int] = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        (
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R /Info 5 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


def _render_section_block(
    ops: List[str],
    y: float,
    heading: str,
    paragraphs: Sequence[str],
    *,
    margin_x: float = 42.0,
    wrap_width: int = 112,
    body_pt: float = 9.2,
    leading_pt: float = 12.6,
) -> float:
    ops.append("0.07 0.14 0.25 rg")
    ops.append(f"BT /F2 10.4 Tf {margin_x:.1f} {y:.1f} Td ({_pdf_escape(heading)}) Tj ET")
    ops.append("0.72 0.78 0.88 RG 0.7 w")
    ops.append(f"{margin_x:.1f} {y - 3.5:.1f} m 570.0 {y - 3.5:.1f} l S")
    y -= 16.5

    ops.append("0.10 0.12 0.16 rg")
    for para in paragraphs:
        wrapped = textwrap.wrap(para, width=wrap_width, break_long_words=False, break_on_hyphens=False)
        for ln in wrapped:
            ops.append(f"BT /F1 {body_pt:.1f} Tf {margin_x:.1f} {y:.1f} Td ({_pdf_escape(ln)}) Tj ET")
            y -= leading_pt
        y -= 5.5
    return y - 5.5


def build_iliad_2page_proposal_pdf_bytes() -> Tuple[bytes, Dict[str, Any]]:
    """Build deterministic 2-page US Letter PDF 1.4 research proposal answering all 6 Iliad questions."""
    margin_x = 42.0

    # --- PAGE 1 ---
    p1: List[str] = [
        "0.07 0.14 0.25 rg",
        "42 712 528 44 re f",
        "1 1 1 rg",
        "BT /F2 13.0 Tf 52 737 Td (" + _pdf_escape("EvalTrace-MCP: Separating Genuine Safety Generalization from Eval Artifacts") + ") Tj ET",
        "0.84 0.90 0.98 rg",
        "BT /F1 8.1 Tf 52 721 Td (" + _pdf_escape("Iliad Open Call for Research Projects  |  Request: $35,000 USD  |  9 Months  |  Nguyen Quang Huy (Independent, Vietnam)") + ") Tj ET",
    ]
    kpi_tiles = (
        ("CORE METHODOLOGY", "Python AST + Brier/ECE Math"),
        ("EMPIRICAL TARGET", "40 Safety Eval Harnesses"),
        ("FALSIFICATION BAR", "3 Pre-Registered Stop Rules"),
        ("BUDGET & TIMELINE", "$35,000 USD | 9 Months (MIT)"),
    )
    for idx, (lbl, val) in enumerate(kpi_tiles):
        tx = margin_x + idx * 134.0
        p1.append("0.94 0.96 0.99 rg")
        p1.append(f"{tx:.1f} 672.0 126.0 32.0 re f")
        p1.append("0.76 0.82 0.90 RG 0.6 w")
        p1.append(f"{tx:.1f} 672.0 126.0 32.0 re S")
        p1.append("0.28 0.36 0.48 rg")
        p1.append(f"BT /F2 6.8 Tf {tx + 7.0:.1f} 693.0 Td ({_pdf_escape(lbl)}) Tj ET")
        p1.append("0.07 0.14 0.25 rg")
        p1.append(f"BT /F2 7.8 Tf {tx + 7.0:.1f} 679.5 Td ({_pdf_escape(val)}) Tj ET")

    y1 = 650.0
    p1_sections = (
        (
            "1. What Question Are We Trying to Answer?",
            [
                "When a frontier AI model improves by 15-30 percentage points on an alignment or safety benchmark, how much of that gain reflects genuine out-of-distribution (OOD) safety generalization versus three silent confounders: (a) evaluation-harness leakage or unseeded stochasticity, (b) benchmark surface memorization, and (c) uncalibrated judge/threshold drift?",
                "We formulate a predictive, mathematically grounded decomposition framework combining static Python AST harness verification (ET-AST-01..08) with exact Murphy (1973) Brier score decomposition (Brier = Reliability - Resolution + Uncertainty), Expected Calibration Error (ECE), exact Wilson 95% intervals, and paired semantic-perturbation testing (Delta_pert = Acc_orig - Acc_pert with McNemar exact tail p-values and Contamination-Sensitivity Index CSI = b / orig_passes).",
            ],
        ),
        (
            "2. Why Does This Matter for Technical AI Safety?",
            [
                "Safety cases, deployment gates, and frontier capability thresholds increasingly rely on automated evaluation suites. Yet evaluation science currently lags model capability scaling: silent harness bugs (label leakage into prompt templates, silent exception swallowing that masks refused trajectories, eval-environment branching, or single-seed point estimates without confidence intervals) can inflate apparent safety margins by 10-40 points without changing underlying model risk.",
                "Without a formal, reproducible method to partition benchmark accuracy into harness validity, calibration reliability, and perturbation-invariant generalization, alignment researchers risk optimizing against measurement noise rather than genuine safety properties.",
            ],
        ),
        (
            "3. What Do We Believe Others May Be Missing?",
            [
                "Most existing evaluation meta-analyses rely on either (i) qualitative spot-checks of benchmark papers or (ii) LLM-as-a-judge audits that introduce circularity when the auditing model shares blind spots with the evaluated model. Conversely, generic static linters check style rather than evaluation-science invariants.",
                "We hypothesize that two complementary, zero-LLM-oracle primitives recover most hidden benchmark invalidity cheaply and deterministically: first, AST-level verification of Python evaluation harnesses directly catches structural leakage, unseeded sampling, eval-env branching, and silent grader exceptions before any token is billed; second, paired semantic-preserving perturbations combined with Murphy Brier decomposition distinguish genuine resolution gains from brittle surface memorization and threshold overconfidence.",
            ],
        ),
    )
    for h, ps in p1_sections:
        y1 = _render_section_block(p1, y1, h, ps)
    if y1 < 48.0:
        raise ValueError(f"PROPOSAL_PAGE1_OVERFLOW:y={y1:.1f}")

    p1.extend([
        "0.76 0.80 0.88 RG 0.6 w 42 42 m 570 42 l S",
        "0.32 0.38 0.46 rg",
        "BT /F1 7.6 Tf 42.0 30.0 Td (" + _pdf_escape("EvalTrace-MCP  |  Iliad Research Open Call Proposal  |  https://evaltrace-mcp.pages.dev  |  Page 1 of 2") + ") Tj ET",
    ])

    # --- PAGE 2 ---
    p2: List[str] = [
        "0.07 0.14 0.25 rg",
        "42 732 528 24 re f",
        "1 1 1 rg",
        "BT /F2 9.8 Tf 52 740 Td (" + _pdf_escape("EvalTrace-MCP Research Proposal (Continued)  --  9-Month Plan, Falsification Criteria & Budget") + ") Tj ET",
    ]
    y2 = 710.0
    p2_sections = (
        (
            "4. Concrete 9-Month Research Plan (M1-M3 Deliverables, 100% Open MIT / CC-BY-4.0)",
            [
                "Pre-Grant Artifact Status (Honest Provenance): Ahead of applying, we built and container-verified EvalTrace-MCP v1.0.0 (MIT, https://github.com/duongynhi000006-tech/evaltrace-mcp and live stateless edge service https://evaltrace-mcp.pages.dev). It ships a working Python 3.10+ ast.NodeVisitor engine (ET-AST-01..08), exact Murphy Brier/ECE/Wilson/McNemar math verified on transparent synthetic unit-test fixtures (CAL-FIX-01..06), and a 4-tool MCP server. No live LLM rollout claims are made pre-grant.",
                "Milestone 1 (Months 1-3): Curate and deterministically audit 40 public open-source AI safety & capability evaluation harnesses (Inspect-AI, lm-evaluation-harness, and alignment eval repos) using expanded AST/CFG dataflow invariants (ET-AST-01..16). Publish a reproducible open catalog of verified harness validity failure modes with exact minimal reproduction patches.",
                "Milestone 2 (Months 4-6): Construct semantic-preserving perturbation generators (variable/identifier renaming, prompt paraphrase invariants, option-order permutation, distractor-length controls) across 8 public safety benchmarks and evaluate 6 open and frontier models to empirically measure Delta_pert, CSI, and Murphy Reliability/Resolution/Uncertainty shifts with seeded paired bootstrap and Wilson 95% CIs.",
                "Milestone 3 (Months 7-9): Validate predictive validity -- test whether M1 AST validity scores and M2 perturbation CSI predict out-of-distribution degradation on held-out post-cutoff eval releases. Release full raw trajectories, deterministic recomputation scripts, and a peer-reviewed methodology paper.",
            ],
        ),
        (
            "5. What Evidence Would Change Our Mind? (Pre-Registered Falsification Criteria)",
            [
                "Falsification Rule F1 (Harness Prevalence): If static AST/CFG auditing across 40 public safety eval harnesses uncovers structural validity bugs (leakage, unseeded RNG, silent exception swallowing, or missing CI) in fewer than 10% (fewer than 4/40) of repositories after independent verification, we will conclude harness-level invalidity is rare and publish the clean null audit rather than scaling static tooling.",
                "Falsification Rule F2 (Perturbation Separation): If paired semantic-preserving perturbations fail to separate known-contaminated vs clean post-cutoff benchmark slices with ROC-AUC >= 0.70 (or if Delta_pert correlates weakly r < 0.25 with held-out OOD drops), we will reject the CSI proxy and pivot M3 analysis toward mechanistic activation-space probes.",
                "Falsification Rule F3 (Calibration Decomposition Utility): If Murphy Reliability/Resolution decomposition fails to outperform raw accuracy in predicting cross-family rank stability across the 6 evaluated models (Spearman rho gain < 0.05), we will document the negative result openly.",
            ],
        ),
        (
            "6. Why Well Placed & $35,000 USD Unit-Rate Budget (Zero Overhead)",
            [
                "Lead Researcher: Nguyen Quang Huy (Independent AI Safety & Systems Verification Engineer, Vietnam; CV hosted at https://evaltrace-mcp.pages.dev/Nguyen_Quang_Huy_AI_Safety_Research_CV.pdf). Demonstrated track record shipping reproducible, container-verified (bwrap) Python AST verifiers, non-circular programmatic shadow-graders, and statistical OOF calibration harnesses with bit-exact SHA-256 auditability.",
                "Exact 9-Month Budget ($35,000 USD total): Lead independent researcher compensation ($2,000/mo x 9 months = $18,000); multi-model evaluation API & open-weight GPU compute across 8 benchmarks x 6 models x perturbation matrix ($9,000); external blind statistical & harness-patch peer review by 2 independent engineers (50h @ $100/hr = $5,000); open archival hosting, datasheet curation & reproducibility container QA ($3,000). Requesting: Funding + Research advice and feedback.",
            ],
        ),
    )
    for h, ps in p2_sections:
        y2 = _render_section_block(p2, y2, h, ps, wrap_width=114, body_pt=8.9, leading_pt=12.0)
    if y2 < 48.0:
        raise ValueError(f"PROPOSAL_PAGE2_OVERFLOW:y={y2:.1f}")

    p2.extend([
        "0.76 0.80 0.88 RG 0.6 w 42 42 m 570 42 l S",
        "0.32 0.38 0.46 rg",
        "BT /F1 7.6 Tf 42.0 30.0 Td (" + _pdf_escape("Contact: duongynhi000005@gmail.com  |  Repo: github.com/duongynhi000006-tech/evaltrace-mcp  |  MIT License  |  Page 2 of 2") + ") Tj ET",
    ])

    s1 = ("\n".join(p1) + "\n").encode("ascii")
    s2 = ("\n".join(p2) + "\n").encode("ascii")
    pdf_bytes = _assemble_pdf([s1, s2], title="EvalTrace-MCP Iliad Research Proposal", author="Nguyen Quang Huy")
    meta = {
        "bytes": len(pdf_bytes),
        "sha256": hashlib.sha256(pdf_bytes).hexdigest(),
        "pages": 2,
        "page1_final_y_pt": round(y1, 2),
        "page2_final_y_pt": round(y2, 2),
    }
    return pdf_bytes, meta


def build_1page_research_cv_pdf_bytes() -> Tuple[bytes, Dict[str, Any]]:
    """Build deterministic 1-page Pure-ASCII AI Safety Research CV PDF for Nguyen Quang Huy."""
    margin_x = 42.0
    ops: List[str] = [
        "0.07 0.14 0.25 rg",
        "42 716 528 40 re f",
        "1 1 1 rg",
        "BT /F2 12.6 Tf 52 739 Td (" + _pdf_escape("Nguyen Quang Huy -- AI Safety & Systems Verification Researcher") + ") Tj ET",
        "0.84 0.90 0.98 rg",
        "BT /F1 8.4 Tf 52 723 Td (" + _pdf_escape("Location: Vietnam  |  Email: duongynhi000005@gmail.com  |  GitHub: github.com/duongynhi000006-tech  |  MIT Open-Source Author") + ") Tj ET",
    ]
    y = 694.0
    sections = (
        (
            "Research Focus",
            [
                "Independent researcher and systems verification engineer focusing on technical AI safety evaluation science, deterministic AST/CFG program verification, non-circular programmatic oversight graders, and statistical calibration & out-of-distribution generalization analysis. Committed to 100% open-source (MIT / CC-BY-4.0), bit-exact reproducible experiments executed in airgapped Linux sandboxes.",
            ],
        ),
        (
            "Selected Open-Source AI Safety & Verification Artifacts (2026)",
            [
                "EvalTrace-MCP (MIT, https://evaltrace-mcp.pages.dev | github.com/duongynhi000006-tech/evaltrace-mcp): Python 3.10+ ast.NodeVisitor evaluation-harness validity auditor (ET-AST-01..08), exact Murphy (1973) Brier score decomposition (Reliability - Resolution + Uncertainty), Expected Calibration Error (ECE), Wilson 95% CI, and paired McNemar semantic-perturbation gap engine with a stateless MCP JSON-RPC 2.0 server.",
                "SubtleTrace-360 & JudgeProbe-MCP (MIT, https://judgeprobe-mcp.pages.dev | github.com/duongynhi000006-tech/judgeprobe-mcp): Programmatic shadow-invariant benchmark architecture and 16-item deterministic sandboxed unit-fixture grader separating natural coding oversight undermining from honest out-of-distribution capability bugs without LLM-judge circularity.",
                "InterpGuard-MCP (MIT, https://interpguard-mcp.pages.dev | github.com/duongynhi000006-tech/interpguard-mcp): Deterministic static verifier for mechanistic interpretability and sparse-autoencoder evaluation pipelines (16 safety and reproducibility invariants, OASIS SARIF 2.1.0 output, zero outbound network calls).",
                "ControlGuard-MCP (MIT, https://controlguard-mcp.pages.dev | github.com/duongynhi000006-tech/controlguard-mcp): Deterministic AI control and sandboxed tool-execution policy auditor verifying fail-closed boundary enforcement and read-only grader isolation.",
            ],
        ),
        (
            "Empirical ML, Forecasting & Reproducibility Experience",
            [
                "Calibration & Statistical Benchmarking: Built automated probabilistic forecasting and out-of-fold calibration pipelines (nested Leave-School-Out cross-validation, paired bootstrap CIs, exact Wilson intervals, Brier/log-score decomposition, and strict temporal/group leakage guards) across scientific speech-assessment and competitive forecasting benchmarks.",
                "Deterministic Container Verification: Engineered reproducible airgapped test harnesses (Linux bubblewrap --unshare-all --unshare-net under unprivileged nobody UID 65534, pre-import SHA-256 companion pinning via O_NOFOLLOW, and zero-external-dependency Python/JavaScript verification suites).",
            ],
        ),
        (
            "Technical Skills & Verification Tooling",
            [
                "Languages: Python 3 (ast, typing, statistical modeling, PyTorch), JavaScript/Node.js ESM, Rust, Go, Bash/Linux systems.",
                "Evaluation & Safety Methods: Static AST/CFG analysis, Murphy Brier/ECE calibration decomposition, McNemar & paired bootstrap hypothesis testing, OASIS SARIF 2.1.0, Model Context Protocol (JSON-RPC 2.0), Linux bubblewrap sandboxing, deterministic cryptographic provenance.",
                "Availability & Open Science: Full-time independent availability from Vietnam; 100% open MIT code, CC-BY-4.0 datasets, and transparent publication of null/negative falsification results.",
            ],
        ),
    )
    for h, ps in sections:
        y = _render_section_block(ops, y, h, ps, wrap_width=112, body_pt=9.1, leading_pt=12.4)
    if y < 48.0:
        raise ValueError(f"CV_PAGE1_OVERFLOW:y={y:.1f}")

    ops.extend([
        "0.76 0.80 0.88 RG 0.6 w 42 42 m 570 42 l S",
        "0.32 0.38 0.46 rg",
        "BT /F1 7.6 Tf 42.0 30.0 Td (" + _pdf_escape("Nguyen Quang Huy -- AI Safety Research CV  |  duongynhi000005@gmail.com  |  https://evaltrace-mcp.pages.dev  |  Page 1 of 1") + ") Tj ET",
    ])
    stream = ("\n".join(ops) + "\n").encode("ascii")
    pdf_bytes = _assemble_pdf([stream], title="Nguyen Quang Huy AI Safety Research CV", author="Nguyen Quang Huy")
    meta = {
        "bytes": len(pdf_bytes),
        "sha256": hashlib.sha256(pdf_bytes).hexdigest(),
        "pages": 1,
        "page1_final_y_pt": round(y, 2),
    }
    return pdf_bytes, meta


def verify_pdf_purity_and_pages(
    pdf_bytes: bytes,
    *,
    expected_pages: int,
    required_phrases: Sequence[str],
) -> Dict[str, Any]:
    """Verify PDF 1.4 header/EOF, exact page count, Pure-ASCII WinAnsi (0 bytes > 0x7F), required phrases, and 0 out-of-scope terms."""
    reasons: List[str] = []
    if not pdf_bytes.startswith(b"%PDF-1.4\n"):
        reasons.append("INVALID_PDF_HEADER")
    if not pdf_bytes.rstrip().endswith(b"%%EOF"):
        reasons.append("MISSING_PDF_EOF")

    non_ascii = sum(1 for b in pdf_bytes if b > 127)
    if non_ascii > 0:
        reasons.append(f"PDF_NON_ASCII_MOJIBAKE_RISK:{non_ascii}")

    text = pdf_bytes.decode("latin-1")
    joined_tj = _extract_tj_text(text)
    page_objs = len(re.findall(r"/Type\s+/Page\b(?!s)", text))
    cnt_m = re.findall(r"/Type\s+/Pages[^>]*/Count\s+(\d+)", text)
    pages_cnt = int(cnt_m[0]) if cnt_m else -1
    if page_objs != expected_pages or pages_cnt != expected_pages:
        reasons.append(f"PDF_PAGE_COUNT_MISMATCH:expected={expected_pages}:objs={page_objs}:count={pages_cnt}")

    for phrase in required_phrases:
        if phrase not in joined_tj:
            reasons.append(f"PDF_MISSING_PHRASE:{phrase}")

    low = (text + " " + joined_tj).lower()
    hits = [tok for tok in OUT_OF_SCOPE_TOKENS if re.search(r"\b" + re.escape(tok) + r"\b", low)]
    if hits:
        reasons.append(f"PDF_OUT_OF_SCOPE_CONTAMINATION:{','.join(sorted(set(hits)))}")

    return {
        "ok": len(reasons) == 0,
        "bytes": len(pdf_bytes),
        "sha256": hashlib.sha256(pdf_bytes).hexdigest(),
        "page_objects": page_objs,
        "pages_count": pages_cnt,
        "pure_ascii_no_mojibake_ok": (non_ascii == 0),
        "zero_out_of_scope_ok": (len(hits) == 0),
        "reasons": reasons,
    }
