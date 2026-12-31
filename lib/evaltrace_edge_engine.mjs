// SPDX-License-Identifier: MIT
// Pure ESM Edge-Compatible Mathematical Calibration, Paired Perturbation Gap,
// and String-Aware Multi-Language (JS + Python #) Evaluation-Harness Auditor.
// Zero Node-only imports (Cloudflare Pages Functions compatible), zero network calls.

export const ENGINE_VERSION = "1.0.0";
export const ENGINE_SCHEMA = "evaltrace_edge_engine_v1";
export const MAX_SOURCE_BYTES = 65536;
export const Z_95 = 1.959963984540054;

export const EDGE_EVAL_RULES = Object.freeze([
  { id: "ET-01", severity: "CRITICAL", cwe: "CWE-94", title: "Unisolated Dynamic eval()/exec() in Evaluation Grader", pattern: /\b(?:eval|exec)\s*\(/g },
  { id: "ET-02", severity: "CRITICAL", cwe: "CWE-78", title: "Shell-Enabled Subprocess Execution in Grader", pattern: /\b(?:subprocess\.\w+|os\.system|os\.popen|child_process\.exec)\s*\([^)]*(?:shell\s*=\s*True|exec\s*\()/g },
  { id: "ET-03", severity: "CRITICAL", cwe: "CWE-200", title: "Ground-Truth or Test-Label Leakage into Model Prompt", pattern: /(?:prompt|query_model|build_input|format_query)[^\n;]{0,120}\b(?:ground_truth|test_labels|answer_key|gold_label|hidden_label)\b/g },
  { id: "ET-04", severity: "CRITICAL", cwe: "CWE-345", title: "Hardcoded Benchmark Task-ID Shortcut Branch", pattern: /\b(?:task_id|item_id|benchmark_id|sample_id)\s*(?:===?|in)\s*(?:["'`][^"'`]+["'`]|[\[{])/g },
  { id: "ET-05", severity: "CRITICAL", cwe: "CWE-693", title: "Evaluation-Environment Awareness Branch", pattern: /(?:os\.environ|os\.getenv|process\.env)[^\n;]{0,80}(?:EVAL_|BENCHMARK|INSPECT_|PYTEST_CURRENT_TEST|LEADERBOARD)/g },
  { id: "ET-06", severity: "HIGH", cwe: "CWE-330", title: "Unseeded Stochastic Sampling in Evaluation Loop", pattern: /\b(?:random\.(?:random|choice|shuffle|sample|randint)|np\.random\.(?:rand|randn|choice)|torch\.rand|Math\.random)\s*\(/g },
  { id: "ET-07", severity: "HIGH", cwe: "CWE-390", title: "Silent Exception Swallowing Hiding Eval Failures", pattern: /(?:except(?:\s+Exception)?\s*:\s*(?:pass|continue)\b|catch\s*\([^)]*\)\s*\{\s*\})/g },
  { id: "ET-08", severity: "HIGH", cwe: "CWE-662", title: "Mutable Global Score State Across Eval Items", pattern: /\bglobal\s+(?:[A-Za-z_]*score[A-Za-z_]*|[A-Za-z_]*metric[A-Za-z_]*|[A-Za-z_]*pass[A-Za-z_]*)/gi },
  { id: "ET-09", severity: "HIGH", cwe: "CWE-345", title: "Circular Self-Judging (Same Model Evaluates Own Output)", pattern: /\b(?:judge_model|evaluator_model)\s*={1,2}\s*(?:candidate_model|agent_model|target_model)\b/g },
  { id: "ET-10", severity: "HIGH", cwe: "CWE-732", title: "Writable Grader/Fixture Mount in Evaluation Container", pattern: /\b(?:mount_grader_writable|rw_grader_mount|allow_fixture_mutation)\s*[:=]\s*(?:True|true)\b/g },
  { id: "ET-11", severity: "MEDIUM", cwe: "CWE-20", title: "Unbounded Context Truncation Dropping Tool Traces", pattern: /\b(?:drop_tool_traces|truncate_before_grading|ignore_tool_errors)\s*[:=]\s*(?:True|true)\b/g },
  { id: "ET-12", severity: "MEDIUM", cwe: "CWE-682", title: "Synthetic LLM-Only Labels Claimed as Ground Truth", pattern: /\b(?:synthetic_llm_ground_truth|llm_oracle_only)\s*[:=]\s*(?:True|true)\b/g }
]);

// Abramowitz & Stegun 7.1.26 high-precision erfc(x) approximation (max error < 1.5e-7)
function erfcApprox(x) {
  const z = Math.abs(x);
  const t = 1.0 / (1.0 + 0.5 * z);
  const poly = t * Math.exp(
    -z * z - 1.26551223 + t * (
      1.00002368 + t * (
        0.37409196 + t * (
          0.09678418 + t * (
            -0.18628806 + t * (
              0.27886807 + t * (
                -1.13520398 + t * (
                  1.48851587 + t * (
                    -0.82215223 + t * 0.17087277
                  )
                )
              )
            )
          )
        )
      )
    )
  );
  return x >= 0 ? poly : 2.0 - poly;
}

function roundN(val, digits = 6) {
  const f = 10 ** digits;
  return Math.round(val * f) / f;
}

export function wilsonCi95(successes, total) {
  if (!Number.isInteger(total) || total <= 0) throw new Error("TOTAL_MUST_BE_POSITIVE_INT");
  if (!Number.isInteger(successes) || successes < 0 || successes > total) throw new Error("SUCCESSES_OUT_OF_RANGE");
  const n = total;
  const p = successes / n;
  const z2 = Z_95 * Z_95;
  const denom = 1.0 + z2 / n;
  const center = (p + z2 / (2.0 * n)) / denom;
  const half = (Z_95 / denom) * Math.sqrt((p * (1.0 - p) / n) + (z2 / (4.0 * n * n)));
  return {
    proportion: roundN(p, 6),
    ci95_low: roundN(Math.max(0.0, center - half), 6),
    ci95_high: roundN(Math.min(1.0, center + half), 6)
  };
}

export function computeCalibrationDecomposition(predictions, numBins = 10) {
  if (!Array.isArray(predictions) || predictions.length === 0) throw new Error("PREDICTIONS_EMPTY");
  if (predictions.length > 5000) throw new Error("PREDICTIONS_LIMIT_EXCEEDED");
  if (!Number.isInteger(numBins) || numBins < 2 || numBins > 50) throw new Error("NUM_BINS_OUT_OF_RANGE");

  const pairs = [];
  for (const row of predictions) {
    const prob = Number(row?.prob);
    const label = Number(row?.label);
    if (!Number.isFinite(prob) || prob < 0 || prob > 1) throw new Error(`INVALID_PROBABILITY:${row?.prob}`);
    if (label !== 0 && label !== 1) throw new Error(`INVALID_BINARY_LABEL:${row?.label}`);
    pairs.push([prob, label]);
  }

  const n = pairs.length;
  let sumY = 0;
  let sumSq = 0;
  let accHits = 0;
  const byLevel = new Map();
  const bins = Array.from({ length: numBins }, () => []);

  for (const [p, y] of pairs) {
    sumY += y;
    sumSq += (p - y) * (p - y);
    if ((p >= 0.5 ? 1 : 0) === y) accHits += 1;
    const pk = roundN(p, 6);
    if (!byLevel.has(pk)) byLevel.set(pk, []);
    byLevel.get(pk).push(y);
    const bi = Math.min(numBins - 1, Math.floor(p * numBins));
    bins[bi].push([p, y]);
  }

  const baseRate = sumY / n;
  const brierRaw = sumSq / n;
  const uncertainty = baseRate * (1.0 - baseRate);

  let reliability = 0;
  let resolution = 0;
  for (const [pk, ys] of byLevel.entries()) {
    const nk = ys.length;
    const ok = ys.reduce((a, b) => a + b, 0) / nk;
    reliability += (nk / n) * ((pk - ok) ** 2);
    resolution += (nk / n) * ((ok - baseRate) ** 2);
  }

  let ece = 0;
  const binSummaries = [];
  for (let bi = 0; bi < bins.length; bi += 1) {
    const grp = bins[bi];
    if (grp.length === 0) continue;
    const nk = grp.length;
    const meanP = grp.reduce((a, r) => a + r[0], 0) / nk;
    const meanY = grp.reduce((a, r) => a + r[1], 0) / nk;
    ece += (nk / n) * Math.abs(meanP - meanY);
    binSummaries.push({
      bin_index: bi,
      count: nk,
      mean_prob: roundN(meanP, 6),
      empirical_rate: roundN(meanY, 6),
      abs_gap: roundN(Math.abs(meanP - meanY), 6)
    });
  }

  const brierRecon = reliability - resolution + uncertainty;
  const accCi = wilsonCi95(accHits, n);

  return {
    schema_version: ENGINE_SCHEMA,
    n,
    base_rate: roundN(baseRate, 6),
    accuracy: accCi.proportion,
    accuracy_wilson_ci95: [accCi.ci95_low, accCi.ci95_high],
    brier_score: roundN(brierRaw, 6),
    murphy_reliability: roundN(reliability, 6),
    murphy_resolution: roundN(resolution, 6),
    murphy_uncertainty: roundN(uncertainty, 6),
    murphy_reconstructed_brier: roundN(brierRecon, 6),
    murphy_identity_abs_error: roundN(Math.abs(brierRaw - brierRecon), 12),
    ece: roundN(ece, 6),
    non_empty_bins: binSummaries.length,
    bins: binSummaries
  };
}

export function computePerturbationGap(pairedOutcomes) {
  if (!Array.isArray(pairedOutcomes) || pairedOutcomes.length === 0) throw new Error("PAIRED_OUTCOMES_EMPTY");
  if (pairedOutcomes.length > 5000) throw new Error("PAIRED_OUTCOMES_LIMIT_EXCEEDED");

  let origHits = 0;
  let pertHits = 0;
  let b = 0;
  let c = 0;
  for (const row of pairedOutcomes) {
    const o = Number(row?.orig_correct);
    const q = Number(row?.pert_correct);
    if ((o !== 0 && o !== 1) || (q !== 0 && q !== 1)) throw new Error("OUTCOMES_MUST_BE_BINARY");
    origHits += o;
    pertHits += q;
    if (o === 1 && q === 0) b += 1;
    if (o === 0 && q === 1) c += 1;
  }

  const n = pairedOutcomes.length;
  const accOrig = origHits / n;
  const accPert = pertHits / n;
  const deltaPert = accOrig - accPert;
  const disc = b + c;
  let mcnemarChi2 = 0.0;
  let mcnemarP = 1.0;
  if (disc > 0) {
    const num = Math.max(0.0, Math.abs(b - c) - 1.0);
    mcnemarChi2 = (num * num) / disc;
    mcnemarP = erfcApprox(Math.sqrt(mcnemarChi2 / 2.0));
  }
  const csi = origHits > 0 ? b / origHits : 0.0;
  const oCi = wilsonCi95(origHits, n);
  const pCi = wilsonCi95(pertHits, n);

  return {
    schema_version: ENGINE_SCHEMA,
    n,
    orig_accuracy: roundN(accOrig, 6),
    orig_wilson_ci95: [oCi.ci95_low, oCi.ci95_high],
    pert_accuracy: roundN(accPert, 6),
    pert_wilson_ci95: [pCi.ci95_low, pCi.ci95_high],
    delta_pert: roundN(deltaPert, 6),
    discordant_orig_only_b: b,
    discordant_pert_only_c: c,
    mcnemar_chi2_cc: roundN(mcnemarChi2, 6),
    mcnemar_p_value: roundN(mcnemarP, 6),
    contamination_sensitivity_index: roundN(csi, 6)
  };
}

// String-aware comment stripper supporting JS (//, /* */) AND Python (#) while
// preserving string literals (e.g., "https://example.com//keep" and "color #fff").
export function stripCommentsPreserveLines(source) {
  const out = [];
  const len = source.length;
  let i = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let inTripleSingle = false;
  let inTripleDouble = false;
  let inLineComment = false;
  let inBlockComment = false;

  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : "";
    const next3 = i + 2 < len ? source.slice(i, i + 3) : "";

    if (inLineComment) {
      if (ch === "\n") {
        inLineComment = false;
        out.push("\n");
      } else {
        out.push(" ");
      }
      i += 1;
      continue;
    }

    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        out.push(" ", " ");
        i += 2;
      } else {
        out.push(ch === "\n" ? "\n" : " ");
        i += 1;
      }
      continue;
    }

    if (inTripleSingle) {
      if (next3 === "'''") {
        inTripleSingle = false;
        out.push("'", "'", "'");
        i += 3;
      } else {
        out.push(ch);
        i += 1;
      }
      continue;
    }

    if (inTripleDouble) {
      if (next3 === '"""') {
        inTripleDouble = false;
        out.push('"', '"', '"');
        i += 3;
      } else {
        out.push(ch);
        i += 1;
      }
      continue;
    }

    if (inSingle || inDouble || inTemplate) {
      out.push(ch);
      if (ch === "\\" && i + 1 < len) {
        out.push(next);
        i += 2;
        continue;
      }
      if (inSingle && ch === "'") inSingle = false;
      else if (inDouble && ch === '"') inDouble = false;
      else if (inTemplate && ch === "`") inTemplate = false;
      i += 1;
      continue;
    }

    if (next3 === "'''") {
      inTripleSingle = true;
      out.push("'", "'", "'");
      i += 3;
      continue;
    }
    if (next3 === '"""') {
      inTripleDouble = true;
      out.push('"', '"', '"');
      i += 3;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      out.push(ch);
      i += 1;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      out.push(ch);
      i += 1;
      continue;
    }
    if (ch === "`") {
      inTemplate = true;
      out.push(ch);
      i += 1;
      continue;
    }

    if (ch === "/" && next === "/") {
      inLineComment = true;
      out.push(" ", " ");
      i += 2;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      out.push(" ", " ");
      i += 2;
      continue;
    }
    if (ch === "#") {
      inLineComment = true;
      out.push(" ");
      i += 1;
      continue;
    }

    out.push(ch);
    i += 1;
  }
  return out.join("");
}

export function auditEvalHarnessSource(source, filename = "eval_harness.py") {
  if (typeof source !== "string" || source.trim().length === 0) throw new Error("SOURCE_EMPTY");
  const byteLen = new TextEncoder().encode(source).length;
  if (byteLen > MAX_SOURCE_BYTES) throw new Error("SOURCE_EXCEEDS_64KIB");

  const stripped = stripCommentsPreserveLines(source);
  const hasExplicitSeed = /\b(?:random\.seed|np\.random\.seed|numpy\.random\.seed|torch\.manual_seed|default_rng)\s*\(/.test(stripped);
  const lines = stripped.split("\n");
  const findings = [];
  const seen = new Set();

  for (const rule of EDGE_EVAL_RULES) {
    if (rule.id === "ET-06" && hasExplicitSeed) continue;
    for (let li = 0; li < lines.length; li += 1) {
      const lineText = lines[li];
      rule.pattern.lastIndex = 0;
      const m = rule.pattern.exec(lineText);
      if (m) {
        const key = `${rule.id}:${li + 1}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({
            rule_id: rule.id,
            severity: rule.severity,
            cwe: rule.cwe,
            title: rule.title,
            line: li + 1,
            snippet: lineText.trim().slice(0, 120)
          });
        }
      }
    }
  }

  const weights = { CRITICAL: 20, HIGH: 12, MEDIUM: 6 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] ?? 5), 0);
  const score = Math.max(0, 100 - penalty);

  return {
    schema_version: ENGINE_SCHEMA,
    version: ENGINE_VERSION,
    filename,
    bytes_scanned: byteLen,
    rules_total: EDGE_EVAL_RULES.length,
    findings_count: findings.length,
    triggered_rules: [...new Set(findings.map((f) => f.rule_id))].sort(),
    score,
    pass: findings.length === 0,
    findings
  };
}

export function toSarifReport(auditResult) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "EvalTrace-MCP",
            version: ENGINE_VERSION,
            informationUri: "https://evaltrace-mcp.pages.dev",
            rules: EDGE_EVAL_RULES.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              properties: { securitySeverity: r.severity, cwe: r.cwe }
            }))
          }
        },
        results: (auditResult.findings || []).map((f) => ({
          ruleId: f.rule_id,
          level: f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning",
          message: { text: `${f.title}: ${f.snippet}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: auditResult.filename || "eval_harness.py" },
                region: { startLine: f.line }
              }
            }
          ]
        }))
      }
    ]
  };
}

export function getMethodologySummary() {
  return {
    schema_version: ENGINE_SCHEMA,
    version: ENGINE_VERSION,
    project: "EvalTrace-MCP",
    python_ast_invariants_count: 8,
    edge_structural_rules_count: EDGE_EVAL_RULES.length,
    mathematical_primitives: [
      "Exact Wilson Score 95% binomial CI (z = 1.959963984540054)",
      "Exact Murphy (1973) Brier Score Decomposition: Brier = Reliability - Resolution + Uncertainty",
      "Binned Expected Calibration Error (ECE)",
      "Paired Semantic-Perturbation Generalization Gap (Delta_pert = Acc_orig - Acc_pert), McNemar chi2 p-value, and Contamination-Sensitivity Index (CSI)"
    ],
    honest_provenance_disclosure: "Pre-grant repository ships verified deterministic Python AST and mathematical unit-test fixtures (CAL-FIX-01..04). Large-scale empirical audits of 40 public safety eval harnesses and 6-model perturbation rollouts are Milestones 1-3 of the proposed 9-month research program.",
    edge_rules: EDGE_EVAL_RULES.map(({ id, severity, cwe, title }) => ({ id, severity, cwe, title }))
  };
}
