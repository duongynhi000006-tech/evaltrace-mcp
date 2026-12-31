# EvalTrace-MCP (`v1.0.0`) -- Deterministic Evaluation Validity & Calibration Decomposition

Pure-stdlib, MIT-licensed technical AI safety verification suite built for **Iliad Research's Open Call for Research Projects (`$35,000 USD` / 9 months)**.

## Scientific Question
When an AI model improves on an alignment or safety benchmark, how much of that gain reflects genuine out-of-distribution (OOD) safety generalization versus:
1. **Evaluation-harness validity bugs** (ground-truth leakage into prompts, unseeded stochasticity, eval-environment branching, hardcoded task IDs, silent exception swallowing, mutable global score state, missing confidence intervals, or unisolated `eval`/`exec`/`shell=True`);
2. **Surface benchmark memorization** that collapses under semantic-preserving perturbations; and
3. **Uncalibrated judge or threshold drift**?

## Two Complementary Zero-LLM-Oracle Engines
1. **Python 3.10+ Real AST & Exact Statistical Calibration Core (`python_core/evaltrace_ast_and_stats.py`)**:
   - Real `ast.NodeVisitor` harness auditor (`ET-AST-01..ET-AST-08`, zero regex AST shortcuts).
   - Exact **Murphy (1973) Brier Score Decomposition** (`Brier = Reliability - Resolution + Uncertainty`), binned **Expected Calibration Error (ECE)**, and exact **Wilson 95% binomial CI** (`z = 1.959963984540054`).
   - Paired semantic-perturbation **Generalization Gap (`Delta_pert = Acc_orig - Acc_pert`)**, continuity-corrected **McNemar chi-square p-value** (`math.erfc`), **Contamination-Sensitivity Index (`CSI`)**, and seeded paired bootstrap 95% CI.
2. **Stateless Cloudflare Pages Edge MCP Server (`functions/mcp.js`, `functions/health.js`, `lib/evaltrace_edge_engine.mjs`)**:
   - JSON-RPC 2.0 `POST /mcp` (`GET /mcp -> 405 + Allow: POST`, malformed JSON `-> 400`, payload `> 64 KiB -> 413`) exposing `4` stateless tools with `0` outbound network calls:
     * `compute_calibration_decomposition`
     * `compute_perturbation_gap`
     * `audit_eval_harness_source` (`ET-01..ET-12` with string-aware `//`, `/* */`, and Python `#` comment stripping + OASIS SARIF 2.1.0 export)
     * `list_evaltrace_methodology`

## Public Research Documents (Pure-ASCII PDF 1.4, Zero Mojibake)
- **2-Page Research Proposal PDF**: [`public/EvalTrace_MCP_Iliad_Research_Proposal.pdf`](public/EvalTrace_MCP_Iliad_Research_Proposal.pdf) (answers all 6 Iliad evaluation questions including 3 pre-registered quantitative falsification rules and `$35,000 USD` unit-rate budget).
- **1-Page Research CV PDF**: [`public/Nguyen_Quang_Huy_AI_Safety_Research_CV.pdf`](public/Nguyen_Quang_Huy_AI_Safety_Research_CV.pdf).

## Honest Pre-Grant Provenance Disclosure
This pre-grant repository ships verified deterministic Python AST fixtures (`fixtures/sample_leaky_eval_harness.py`, `fixtures/sample_hardened_eval_harness.py`) and transparent mathematical unit-test fixtures (`CAL-FIX-01..04`) proving exact analytical identities (`|Brier - (Rel - Res + Unc)| < 1e-9`). Large-scale empirical audits of 40 public safety eval harnesses and 6-model live perturbation rollouts are Milestones 1-3 of the proposed 9-month research program.

## Verification Commands
```bash
node scripts/evaltrace_cli.mjs --version
node scripts/evaltrace_cli.mjs --verify-stage
node scripts/evaltrace_cli.mjs --self-test
node --test tests/test_evaltrace_clean_public.mjs
python3 -O -B -W error -m unittest discover -s tests -p "test_*.py" -v
```
