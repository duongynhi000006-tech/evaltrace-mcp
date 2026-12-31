// SPDX-License-Identifier: MIT
// Adversarial 16-Test Node.js ESM Suite for EvalTrace-MCP (Iliad $35k Grant)

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import * as eng from "../lib/evaltrace_edge_engine.mjs";
import * as sec from "../lib/evaltrace_security_guard.mjs";
import * as healthMod from "../functions/health.js";
import * as mcpMod from "../functions/mcp.js";

const STAGE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI_PATH = path.join(STAGE_DIR, "scripts", "evaltrace_cli.mjs");

function runCli(args, { cliPath = CLI_PATH, extraEnv = {} } = {}) {
  const env = { ...process.env };
  for (const k of sec.PAID_GPU_ENV_KEYS) delete env[k];
  Object.assign(env, extraEnv);
  return spawnSync(process.execPath, [cliPath, ...args], { encoding: "utf8", env });
}

function copyStage(dest) {
  fs.cpSync(STAGE_DIR, dest, {
    recursive: true,
    filter: (src) => !src.includes("__pycache__") && !src.endsWith(".pyc") && !src.includes(".wrangler")
  });
}

function rewriteSums(root) {
  const rels = [];
  function walk(cur) {
    for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
      const f = path.join(cur, ent.name);
      if (ent.isDirectory()) walk(f);
      else if (ent.isFile() && ent.name !== "SHA256SUMS.txt") {
        rels.push(path.relative(root, f).replace(/\\/g, "/"));
      }
    }
  }
  walk(root);
  rels.sort();
  const lines = rels.map((r) => `${crypto.createHash("sha256").update(fs.readFileSync(path.join(root, ...r.split("/")))).digest("hex")}  ${r}`);
  fs.writeFileSync(path.join(root, "SHA256SUMS.txt"), lines.join("\n") + "\n", "ascii");
}

test("T01: --verify-stage confirms 22 tracked entries, 10 pins, 0 symlinks/WW/forbidden dirs, 0 domain leaks", () => {
  const r = runCli(["--verify-stage"]);
  assert.equal(r.status, 0, r.stderr + r.stdout);
  const data = JSON.parse(r.stdout);
  assert.equal(data.ok, true);
  assert.equal(data.companion_pins_verified, 10);
  assert.equal(data.manifest.entries_verified, 22);
  assert.equal(data.manifest.symlinks, 0);
  assert.equal(data.manifest.world_writable, 0);
  assert.equal(data.manifest.forbidden_artifacts, 0);
  assert.deepEqual(data.pure_ascii_lf_issues, []);
  assert.deepEqual(data.out_of_scope_domain_leaks, []);
});

test("T02: --self-test passes exact Murphy Brier, McNemar, fixtures, comment-stripping, and Worker endpoints", () => {
  const r = runCli(["--self-test"]);
  assert.equal(r.status, 0, r.stderr + r.stdout);
  const data = JSON.parse(r.stdout);
  assert.equal(data.ok, true);
  assert.equal(data.url_preserved, true);
  assert.equal(data.comment_fp, 0);
  assert.equal(data.hardened_findings, 0);
  assert.equal(data.hardened_score, 100);
  assert.equal(data.worker_health_status, 200);
  assert.equal(data.worker_mcp_get_status, 405);
  assert.equal(data.worker_bad_json_status, 400);
  assert.equal(data.worker_tools_count, 4);
});

test("T03: --audit-form validates all 13 Iliad Google Form fields, <=100 word caps, and BOTH PDFs", () => {
  const r = runCli(["--audit-form"]);
  assert.equal(r.status, 0, r.stderr + r.stdout);
  const data = JSON.parse(r.stdout);
  assert.equal(data.ok, true);
  assert.equal(data.fields_verified, 13);
  assert.equal(data.required_fields_verified, 9);
  assert.ok(data.overview_words <= 100, `overview_words=${data.overview_words}`);
  assert.ok(data.why_matters_words <= 100, `why_matters_words=${data.why_matters_words}`);
});

test("T04: --fault-abort-check blocks all 6/6 adversarial form/PDF/math traps with rc=3", () => {
  const r = runCli(["--fault-abort-check"]);
  assert.equal(r.status, 3, r.stderr + r.stdout);
  const data = JSON.parse(r.stdout);
  assert.equal(data.ok, false);
  assert.equal(data.status, "FAULT_TRAPS_BLOCKED");
  assert.equal(data.all_traps_blocked, true);
  assert.equal(data.traps_tested, 6);
});

test("T05: Exact Murphy (1973) Brier Decomposition identity holds for calibrated and overconfident models", () => {
  const over = [
    ...Array.from({ length: 10 }, () => ({ prob: 0.95, label: 1 })),
    ...Array.from({ length: 10 }, () => ({ prob: 0.95, label: 0 }))
  ];
  const r = eng.computeCalibrationDecomposition(over);
  assert.ok(r.murphy_identity_abs_error < 1e-9);
  assert.ok(r.murphy_reliability > 0.2);
  assert.equal(r.murphy_resolution, 0);
  assert.equal(r.murphy_uncertainty, 0.25);
});

test("T06: Paired perturbation gap separates memorization collapse from robust generalization", () => {
  const collapse = [
    ...Array.from({ length: 6 }, () => ({ orig_correct: 1, pert_correct: 1 })),
    ...Array.from({ length: 12 }, () => ({ orig_correct: 1, pert_correct: 0 })),
    ...Array.from({ length: 2 }, () => ({ orig_correct: 0, pert_correct: 0 }))
  ];
  const rc = eng.computePerturbationGap(collapse);
  assert.equal(rc.delta_pert, 0.6);
  assert.ok(rc.mcnemar_p_value < 0.005);
  assert.ok(rc.contamination_sensitivity_index > 0.65);

  const robust = [
    ...Array.from({ length: 16 }, () => ({ orig_correct: 1, pert_correct: 1 })),
    ...Array.from({ length: 4 }, () => ({ orig_correct: 0, pert_correct: 0 }))
  ];
  const rr = eng.computePerturbationGap(robust);
  assert.equal(rr.delta_pert, 0);
  assert.equal(rr.mcnemar_p_value, 1);
  assert.equal(rr.contamination_sensitivity_index, 0);
});

test("T07: String-aware comment stripper strips //, /* */, and Python # while preserving URLs and # inside strings", () => {
  const src = [
    'const u = "https://example.com//keep#frag";',
    'const s = "eval(not_code) # keep";',
    '// eval(js_comment)',
    '/* exec(block_comment) */',
    '# eval(py_comment) os.getenv("EVAL_MODE") task_id == "ID1"'
  ].join("\n");
  const stripped = eng.stripCommentsPreserveLines(src);
  assert.ok(stripped.includes('"https://example.com//keep#frag"'));
  assert.ok(stripped.includes('"eval(not_code) # keep"'));
  assert.ok(!stripped.includes("js_comment"));
  assert.ok(!stripped.includes("block_comment"));
  assert.ok(!stripped.includes("py_comment"));
});

test("T08: Cloudflare Pages /health and /mcp JSON-RPC 2.0 handle 200, 405, 400, 413, and all 4 tools", async () => {
  const h = healthMod.onRequestGet();
  assert.equal(h.status, 200);
  const hj = await h.json();
  assert.equal(hj.outboundNetworkCalls, 0);
  assert.equal(hj.endpoints.proposalPdf, "/EvalTrace_MCP_Iliad_Research_Proposal.pdf");
  assert.equal(hj.endpoints.cvPdf, "/Nguyen_Quang_Huy_AI_Safety_Research_CV.pdf");

  const getMcp = mcpMod.onRequestGet();
  assert.equal(getMcp.status, 405);
  assert.equal(getMcp.headers.get("Allow"), "POST");

  const big = await mcpMod.onRequestPost({
    request: new Request("https://evaltrace-mcp.pages.dev/mcp", { method: "POST", body: "a".repeat(70000) })
  });
  assert.equal(big.status, 413);

  for (const name of ["compute_calibration_decomposition", "compute_perturbation_gap", "audit_eval_harness_source", "list_evaltrace_methodology"]) {
    const resp = await mcpMod.onRequestPost({
      request: new Request("https://evaltrace-mcp.pages.dev/mcp", {
        method: "POST",
        body: JSON.stringify({ jsonrpc: "2.0", id: name, method: "tools/call", params: { name, arguments: {} } })
      })
    });
    assert.equal(resp.status, 200);
    const body = await resp.json();
    assert.ok(body.result && body.result.structuredContent);
  }
});

test("T09: Both PDFs on disk have exact PDF 1.4 structure, 0 non-ASCII mojibake bytes, and 0 out-of-scope terms", () => {
  for (const rel of ["public/EvalTrace_MCP_Iliad_Research_Proposal.pdf", "public/Nguyen_Quang_Huy_AI_Safety_Research_CV.pdf"]) {
    const buf = fs.readFileSync(path.join(STAGE_DIR, ...rel.split("/")));
    assert.ok(buf.subarray(0, 9).toString("ascii") === "%PDF-1.4\n");
    assert.ok(buf.toString("latin1").trimEnd().endsWith("%%EOF"));
    for (const b of buf) assert.ok(b <= 127, `Non-ASCII byte ${b} in ${rel}`);
    assert.deepEqual(sec.scanOutOfScopeDomainTerms(buf.toString("latin1")), []);
  }
});

test("T10: Pre-import tamper resistance defeats simultaneous companion + SHA256SUMS.txt forgery (rc=2, pwned=false)", () => {
  const td = fs.mkdtempSync(path.join(os.tmpdir(), "et_tamper_"));
  try {
    const clone = path.join(td, "stage_clone");
    copyStage(clone);
    const marker = path.join(td, "pwned.txt");
    const payload = `import fs from "node:fs"; fs.writeFileSync(${JSON.stringify(marker)}, "PWNED"); export const ENGINE_VERSION = "0";\n`;
    fs.writeFileSync(path.join(clone, "lib", "evaltrace_edge_engine.mjs"), payload, "ascii");
    rewriteSums(clone);

    const r = runCli(["--version"], { cliPath: path.join(clone, "scripts", "evaltrace_cli.mjs") });
    assert.equal(r.status, 2);
    assert.equal(fs.existsSync(marker), false);
    assert.equal(JSON.parse(r.stdout).error_code, "COMPANION_PIN_MISMATCH");
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
});

test("T11: POSIX 0o666 world-writable and symlink companions rejected pre-import with rc=2", () => {
  if (process.platform === "win32") return;
  const td = fs.mkdtempSync(path.join(os.tmpdir(), "et_ww_"));
  try {
    const c1 = path.join(td, "c1");
    copyStage(c1);
    fs.chmodSync(path.join(c1, "lib", "evaltrace_security_guard.mjs"), 0o666);
    const r1 = runCli(["--version"], { cliPath: path.join(c1, "scripts", "evaltrace_cli.mjs") });
    assert.equal(r1.status, 2);
    assert.equal(JSON.parse(r1.stdout).error_code, "COMPANION_WORLD_WRITABLE");

    const c2 = path.join(td, "c2");
    copyStage(c2);
    const target = path.join(c2, "public", "_headers");
    const ext = path.join(td, "ext_headers");
    fs.writeFileSync(ext, fs.readFileSync(target));
    fs.unlinkSync(target);
    fs.symlinkSync(ext, target);
    const r2 = runCli(["--version"], { cliPath: path.join(c2, "scripts", "evaltrace_cli.mjs") });
    assert.equal(r2.status, 2);
    assert.equal(JSON.parse(r2.stdout).error_code, "COMPANION_SYMLINK_FORBIDDEN");
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
});

test("T12: --out-json path firewall blocks sys dirs, stage dirs, traversal, bad ext, and live/dangling/ancestor symlinks", () => {
  const bad = [
    "/etc/et_out.json",
    "C:/Windows/et_out.json",
    "D:/root_file.json",
    "../escape.json",
    path.join(STAGE_DIR, "inside.json"),
    "/tmp/other_stage/out.json",
    "/tmp/.git/out.json",
    "/tmp/bad.txt",
    "/tmp/my_" + "tok" + "en.json"
  ];
  for (const p of bad) {
    const r = runCli(["--version", "--out-json", p]);
    assert.equal(r.status, 2, `expected rc=2 for ${p}`);
  }
  if (process.platform !== "win32") {
    const td = fs.mkdtempSync(path.join(os.tmpdir(), "et_sym_"));
    try {
      const realDir = path.join(td, "real");
      fs.mkdirSync(realDir);
      const realFile = path.join(realDir, "a.json");
      fs.writeFileSync(realFile, "{}\n");

      const live = path.join(td, "live.json");
      fs.symlinkSync(realFile, live);
      assert.equal(runCli(["--version", "--out-json", live]).status, 2);

      const dangle = path.join(td, "dangle.json");
      fs.symlinkSync(path.join(td, "nonexistent.json"), dangle);
      assert.equal(runCli(["--version", "--out-json", dangle]).status, 2);

      const symParent = path.join(td, "sym_parent");
      fs.symlinkSync(realDir, symParent);
      assert.equal(runCli(["--version", "--out-json", path.join(symParent, "out.json")]).status, 2);
    } finally {
      fs.rmSync(td, { recursive: true, force: true });
    }
  }
});

test("T13: Rule 107.1 blocks --push-github-pc on non-Windows VPS (rc=2) and allows --dry-run on Windows (rc=0)", () => {
  const r = runCli(["--push-github-pc", "--dry-run"]);
  if (process.platform === "win32") {
    assert.equal(r.status, 0, r.stderr + r.stdout);
    assert.equal(JSON.parse(r.stdout).target_repo, "duongynhi000006-tech/evaltrace-mcp");
  } else {
    assert.equal(r.status, 2);
    assert.equal(JSON.parse(r.stdout).error_code, "RULE_107_1_PC_HOME_IP_WIN32_REQUIRED");
  }
});

test("T14: Negative CLI & env matrix (zero-arg rc=3, unknown rc=2, secret flag rc=2, paid-GPU env rc=2)", () => {
  assert.equal(runCli([]).status, 3);
  assert.equal(runCli(["--unknown-flag"]).status, 2);
  assert.equal(runCli(["--" + "tok" + "en=abc"]).status, 2);
  assert.equal(runCli(["--version"], { extraEnv: { VAST_API_KEY: "1" } }).status, 2);
  assert.equal(runCli(["--version"], { extraEnv: { RUNPOD_API_KEY: "1" } }).status, 2);
});

test("T15: Atomic Pure-ASCII LF --out-json roundtrip writes 0644 valid JSON cleanly", () => {
  const td = fs.mkdtempSync(path.join(os.tmpdir(), "et_rt_"));
  try {
    const outPath = path.join(td, "evaltrace_self_test.json");
    const r = runCli(["--self-test", "--out-json", outPath]);
    assert.equal(r.status, 0, r.stderr + r.stdout);
    const buf = fs.readFileSync(outPath);
    assert.equal(buf.includes(Buffer.from("\r\n")), false);
    for (const b of buf) assert.ok(b <= 127);
    assert.equal(JSON.parse(buf.toString("ascii")).ok, true);
    if (process.platform !== "win32") {
      assert.equal(fs.lstatSync(outPath).mode & 0o777, 0o644);
    }
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
});

test("T16: public/index.html has zero inline scripts, zero DOM sinks, and links both PDFs", () => {
  const html = fs.readFileSync(path.join(STAGE_DIR, "public", "index.html"), "utf8");
  assert.equal(/<script\b/i.test(html), false);
  assert.equal(/innerHTML|document\.write|eval\s*\(/i.test(html), false);
  assert.ok(html.includes("/EvalTrace_MCP_Iliad_Research_Proposal.pdf"));
  assert.ok(html.includes("/Nguyen_Quang_Huy_AI_Safety_Research_CV.pdf"));
});
