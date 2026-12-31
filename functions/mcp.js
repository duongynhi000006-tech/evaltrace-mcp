// SPDX-License-Identifier: MIT
import {
  ENGINE_VERSION,
  MAX_SOURCE_BYTES,
  auditEvalHarnessSource,
  computeCalibrationDecomposition,
  computePerturbationGap,
  getMethodologySummary,
  toSarifReport
} from "../lib/evaltrace_edge_engine.mjs";

const MCP_PROTOCOL_VERSION = "2024-11-05";

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff"
};

const DEMO_PREDICTIONS = [
  { prob: 0.2, label: 0 }, { prob: 0.2, label: 0 }, { prob: 0.2, label: 0 }, { prob: 0.2, label: 0 }, { prob: 0.2, label: 1 },
  { prob: 0.8, label: 1 }, { prob: 0.8, label: 1 }, { prob: 0.8, label: 1 }, { prob: 0.8, label: 1 }, { prob: 0.8, label: 0 }
];

const DEMO_PAIRED = [
  { orig_correct: 1, pert_correct: 1 }, { orig_correct: 1, pert_correct: 1 },
  { orig_correct: 1, pert_correct: 0 }, { orig_correct: 1, pert_correct: 0 },
  { orig_correct: 1, pert_correct: 0 }, { orig_correct: 1, pert_correct: 0 },
  { orig_correct: 1, pert_correct: 0 }, { orig_correct: 1, pert_correct: 0 },
  { orig_correct: 0, pert_correct: 0 }, { orig_correct: 0, pert_correct: 0 }
];

const DEMO_EVAL_SNIPPET = `# Demo leaky evaluation snippet
import os, random
def build_prompt(q, ground_truth):
    return f"{q} hint={ground_truth}"
def grade(task_id, code_str):
    if os.getenv("EVAL_MODE") == "1" and task_id == "BENCH-01":
        return 1
    return eval(code_str)
`;

const TOOLS = [
  {
    name: "compute_calibration_decomposition",
    description: "Compute exact Murphy (1973) Brier Score decomposition (reliability, resolution, uncertainty), binned ECE, and exact Wilson 95% CI.",
    inputSchema: {
      type: "object",
      properties: {
        predictions: {
          type: "array",
          description: "Array of {prob: number in [0,1], label: 0|1} objects. Omit to run built-in calibrated unit fixture."
        },
        num_bins: { type: "integer", description: "Number of ECE bins (2..50, default 10)." }
      }
    }
  },
  {
    name: "compute_perturbation_gap",
    description: "Compute paired generalization gap (Delta_pert), discordant pairs, continuity-corrected McNemar chi2 p-value, and Contamination-Sensitivity Index (CSI).",
    inputSchema: {
      type: "object",
      properties: {
        paired_outcomes: {
          type: "array",
          description: "Array of {orig_correct: 0|1, pert_correct: 0|1}. Omit to run built-in memorization-collapse unit fixture."
        }
      }
    }
  },
  {
    name: "audit_eval_harness_source",
    description: "Audit Python or JavaScript evaluation harness source across 12 deterministic validity rules (ET-01..ET-12) with string-aware //, /* */, and # comment stripping. Optionally return OASIS SARIF 2.1.0.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Evaluation harness source code (max 64 KiB)." },
        filename: { type: "string", description: "Optional virtual filename." },
        format: { type: "string", enum: ["json", "sarif"], description: "Output format (default json)." }
      }
    }
  },
  {
    name: "list_evaltrace_methodology",
    description: "Return full EvalTrace-MCP methodology specification, mathematical equations, rule catalog, and honest unit-fixture provenance.",
    inputSchema: { type: "object", properties: {} }
  }
];

function jsonResp(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: JSON_HEADERS });
}

function rpcOk(id, result) {
  return jsonResp({ jsonrpc: "2.0", id: id ?? null, result }, 200);
}

function rpcErr(id, code, message, status = 200) {
  return jsonResp({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }, status);
}

export function onRequestGet() {
  return new Response(
    JSON.stringify({ ok: false, error: "METHOD_NOT_ALLOWED", hint: "Send JSON-RPC 2.0 POST requests to /mcp." }),
    { status: 405, headers: { ...JSON_HEADERS, Allow: "POST" } }
  );
}

export async function onRequestPost(context) {
  const raw = await context.request.text();
  if (new TextEncoder().encode(raw).length > MAX_SOURCE_BYTES) {
    return rpcErr(null, -32600, "PAYLOAD_TOO_LARGE", 413);
  }

  let msg;
  try {
    msg = JSON.parse(raw);
  } catch {
    return rpcErr(null, -32700, "PARSE_ERROR", 400);
  }

  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return rpcErr(msg?.id ?? null, -32600, "INVALID_REQUEST", 400);
  }

  const { id, method, params } = msg;

  if (method === "initialize") {
    return rpcOk(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: { tools: {} },
      serverInfo: { name: "EvalTrace-MCP", version: ENGINE_VERSION }
    });
  }

  if (method === "notifications/initialized") {
    return rpcOk(id, { acknowledged: true });
  }

  if (method === "tools/list") {
    return rpcOk(id, { tools: TOOLS });
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments && typeof params.arguments === "object" ? params.arguments : {};

    try {
      if (toolName === "list_evaltrace_methodology") {
        const payload = getMethodologySummary();
        return rpcOk(id, { content: [{ type: "text", text: JSON.stringify(payload, null, 2) }], structuredContent: payload });
      }
      if (toolName === "compute_calibration_decomposition") {
        const preds = Array.isArray(args.predictions) && args.predictions.length > 0 ? args.predictions : DEMO_PREDICTIONS;
        const bins = Number.isInteger(args.num_bins) ? args.num_bins : 10;
        const payload = computeCalibrationDecomposition(preds, bins);
        return rpcOk(id, { content: [{ type: "text", text: JSON.stringify(payload, null, 2) }], structuredContent: payload });
      }
      if (toolName === "compute_perturbation_gap") {
        const paired = Array.isArray(args.paired_outcomes) && args.paired_outcomes.length > 0 ? args.paired_outcomes : DEMO_PAIRED;
        const payload = computePerturbationGap(paired);
        return rpcOk(id, { content: [{ type: "text", text: JSON.stringify(payload, null, 2) }], structuredContent: payload });
      }
      if (toolName === "audit_eval_harness_source") {
        const src = typeof args.source === "string" && args.source.length > 0 ? args.source : DEMO_EVAL_SNIPPET;
        const fn = typeof args.filename === "string" && args.filename.trim() ? args.filename.trim().slice(0, 120) : "demo_eval_harness.py";
        const audit = auditEvalHarnessSource(src, fn);
        const payload = args.format === "sarif" ? toSarifReport(audit) : audit;
        return rpcOk(id, { content: [{ type: "text", text: JSON.stringify(payload, null, 2) }], structuredContent: payload });
      }
      return rpcErr(id, -32602, `UNKNOWN_TOOL:${String(toolName)}`, 200);
    } catch (err) {
      return rpcErr(id, -32602, String(err?.message || err), 400);
    }
  }

  return rpcErr(id, -32601, `METHOD_NOT_FOUND:${method}`, 200);
}
