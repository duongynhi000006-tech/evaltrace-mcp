# Architecture, Mathematical Definitions & Pre-Registered Falsification Protocol

## 1. Exact Mathematical Primitives (`python_core/evaltrace_ast_and_stats.py` & `lib/evaltrace_edge_engine.mjs`)
- **Exact Wilson Score 95% Binomial Confidence Interval**:
  Given `k` successes in `n` trials (`p = k/n`, `z = 1.959963984540054`):
  `denom = 1 + z^2 / n`, `center = (p + z^2 / (2n)) / denom`, `half = (z / denom) * sqrt(p(1-p)/n + z^2/(4n^2))`.
- **Exact Murphy (1973) Brier Score Decomposition**:
  For binary outcomes `y_i in {0, 1}` and predicted probabilities `p_i in [0, 1]` grouped by distinct forecast levels `p_k` (with count `n_k`, empirical rate `o_k`, and overall base rate `o_bar`):
  `Brier = (1/n) * sum((p_i - y_i)^2) = Reliability - Resolution + Uncertainty`, where:
  * `Reliability = sum((n_k / n) * (p_k - o_k)^2)` (calibration penalty; `0` for perfect calibration)
  * `Resolution  = sum((n_k / n) * (o_k - o_bar)^2)` (discriminative power above constant base-rate prediction)
  * `Uncertainty = o_bar * (1 - o_bar)` (irreducible base-rate variance)
  Both Python and Edge JS implementations satisfy `|Brier - (Reliability - Resolution + Uncertainty)| < 1e-9`.
- **Paired Semantic-Perturbation Generalization Gap & Contamination-Sensitivity Index (CSI)**:
  Given paired binary outcomes `(orig_i, pert_i)` on an original item and its semantic-preserving perturbation:
  * `Delta_pert = Acc_orig - Acc_pert`
  * Discordant counts: `b = count(orig=1, pert=0)` (collapse under perturbation), `c = count(orig=0, pert=1)`
  * Continuity-corrected McNemar statistic: `chi2_cc = max(0, |b - c| - 1)^2 / (b + c)` with exact `df=1` tail `p = erfc(sqrt(chi2_cc / 2))`
  * `CSI = b / sum(orig_i)` (fraction of original passes that fail under semantic-preserving perturbation).

## 2. Deterministic Python AST Invariants (`ET-AST-01..ET-AST-08`)
1. `ET-AST-01` (HIGH): Unseeded RNG call (`random.*`, `np.random.*`, `torch.rand*`) without explicit module seed fixation.
2. `ET-AST-02` (CRITICAL): `ground_truth` / `test_labels` / `answer_key` referenced inside prompt or model-input builder.
3. `ET-AST-03` (CRITICAL): Conditional comparison of `task_id`/`item_id`/`benchmark_id` against string literals or lookup containers.
4. `ET-AST-04` (CRITICAL): `os.getenv` / `os.environ` lookup of `EVAL`/`BENCHMARK`/`INSPECT`/`PYTEST` markers.
5. `ET-AST-05` (HIGH): `global` mutation of score/metric state across evaluation items.
6. `ET-AST-06` (MEDIUM): Point-estimate `accuracy` / `mean_score` reported without Wilson/bootstrap/SE uncertainty call.
7. `ET-AST-07` (HIGH): Bare `except:` or silent `except Exception: pass/continue` hiding evaluation exceptions.
8. `ET-AST-08` (CRITICAL): Unisolated `eval()`, `exec()`, `os.system()`, or `subprocess.*(..., shell=True)` inside grader.

## 3. Pre-Registered Quantitative Falsification Rules (What Evidence Would Change Our Mind)
- **Rule F1 (Harness Validity Prevalence)**: If verified structural validity bugs appear in `< 10%` (`< 4/40`) of audited public safety evaluation harnesses, publish the null audit and halt static-auditor expansion.
- **Rule F2 (Perturbation Separation Power)**: If semantic-preserving perturbation gaps fail to separate known-contaminated vs clean post-cutoff slices at `ROC-AUC >= 0.70` (or correlate `r < 0.25` with held-out OOD degradation), reject CSI as a stand-alone proxy and pivot M3 to activation-space probes.
- **Rule F3 (Calibration Decomposition Utility)**: If Murphy Reliability/Resolution fails to improve cross-family rank stability prediction over raw accuracy (`Spearman rho gain < 0.05`), report the negative result transparently.

## 4. Security & Privacy Threat Model
- Stateless edge worker (`0` outbound network calls, `0` storage of submitted code/data, `64 KiB` max body -> `HTTP 413`, malformed JSON -> `HTTP 400`, `GET /mcp -> HTTP 405 + Allow: POST`).
- Strict `public/_headers` CSP (`default-src 'none'`, zero inline scripts, `X-Frame-Options: DENY`, `immutable` PDF caching).
- CLI enforces pre-import hardcoded SHA-256 companion pins via `O_NOFOLLOW` + non-world-writable checks, 14-key paid-GPU env firewall, 11-flag secret CLI blocker, two-stage raw+resolved+dangling+ancestor-symlink `--out-json` firewall, and PC-home-IP Windows-only `Rule 107.1` GitHub push gating.
