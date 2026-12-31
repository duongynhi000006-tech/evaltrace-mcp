// SPDX-License-Identifier: MIT
import {
  EDGE_EVAL_RULES,
  ENGINE_VERSION,
  MAX_SOURCE_BYTES
} from "../lib/evaltrace_edge_engine.mjs";

export function onRequestGet() {
  return new Response(
    JSON.stringify(
      {
        ok: true,
        service: "EvalTrace-MCP",
        version: ENGINE_VERSION,
        domain: "technical-ai-safety-evaluation-science",
        pythonAstRulesCount: 8,
        edgeStructuralRulesCount: EDGE_EVAL_RULES.length,
        mcpToolsCount: 4,
        outboundNetworkCalls: 0,
        stateless: true,
        strictCsp: true,
        maxPayloadBytes: MAX_SOURCE_BYTES,
        endpoints: {
          mcp: "/mcp",
          health: "/health",
          serverCard: "/.well-known/mcp/server-card.json",
          proposalPdf: "/EvalTrace_MCP_Iliad_Research_Proposal.pdf",
          cvPdf: "/Nguyen_Quang_Huy_AI_Safety_Research_CV.pdf"
        }
      },
      null,
      2
    ),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff"
      }
    }
  );
}
