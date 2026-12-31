#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Hardened CLI Verifier & PC-Only Rule 107.1 Deploy Gate for EvalTrace-MCP (Iliad $35k Grant).
// Enforces BEFORE importing local modules:
//   1. 14/14 PAID_GPU_ENV_KEYS firewall (rc=2)
//   2. 11/11 FORBIDDEN_CLI_SECRET_FLAGS blocker (rc=2)
//   3. 10/10 hardcoded COMPANION_SHA256_PINS via O_NOFOLLOW + non-WW (rc=2)

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const CLI_VERSION = "1.0.0";
const CLI_SCHEMA = "evaltrace_mcp_cli_v1";
const THIS_FILE = fileURLToPath(import.meta.url);
const STAGE_DIR = path.resolve(path.dirname(THIS_FILE), "..");

const PAID_GPU_ENV_KEYS = [
  "VAST_API_KEY",
  "RUNPOD_API_KEY",
  "LAMBDA_API_KEY",
  "MODAL_PAID_OVERRIDE",
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "GCP_BILLING_ACCOUNT",
  "GOOGLE_CLOUD_BILLING",
  "AZURE_SUBSCRIPTION_ID",
  "PAPERSPACE_API_KEY",
  "COREWEAVE_API_KEY",
  "TENSORDOCK_API_KEY",
  "SHADEFORM_API_KEY",
  "PRIME_INTELLECT_API_KEY"
];

const FORBIDDEN_CLI_SECRET_FLAGS = [
  "--" + "tok" + "en",
  "--" + "api" + "-key",
  "--" + "api" + "_key",
  "--" + "sec" + "ret",
  "--" + "pass" + "word",
  "--" + "pass" + "wd",
  "--" + "bear" + "er",
  "--" + "au" + "th",
  "--" + "va" + "st-api-key",
  "--" + "cre" + "dential",
  "--" + "cre" + "ds"
];

const COMPANION_SHA256_PINS = Object.freeze({
  "lib/evaltrace_edge_engine.mjs": "296d5f7c62d4e61046e1f99442dc75a5f94b5c2033c6fe495676b5f3679cbdf4",
  "lib/evaltrace_security_guard.mjs": "cce9bc286f5c07b15e256add2529dc12471acdb9c05d19139f4be6887e22385f",
  "functions/health.js": "432130f3b56a60b0c4ed71699154db5a8ab1bf8fdc7e029eb849e33b3bdfbcc0",
  "functions/mcp.js": "4d86db3784a33a9abb55bdb18d6273d0d72fdadab0bace6e7b4c7df18aedb5b1",
  "python_core/evaltrace_ast_and_stats.py": "69b503b5720e3c9635e4e1e0df177adb21f806a3802fc36c066655ae7b187d13",
  "python_core/generate_iliad_pdfs.py": "7b46ce2cc9d5fd1c2e10f0b71666f5b7c58bbda72ba0cad65ad3338997058253",
  "manifests/iliad_35k_evaltrace_form_manifest.json": "72a706ce0455d28cecc0b8668b090a1c69852feed1e1b2d94f1dd992ee5c47b8",
  "public/EvalTrace_MCP_Iliad_Research_Proposal.pdf": "4a9d4ff4e7ac6a2ddd98f317e934c243e5b3678897e869f498100ed39102e011",
  "public/Nguyen_Quang_Huy_AI_Safety_Research_CV.pdf": "bc41c2893dd61c62d57f1ed7fa2bcbda3f65945e9f2e14d8ade46dfe665b24ba",
  "public/_headers": "1529e5419f48082d3a3ea1bffe875e635451286c7a90a76e6aad00b201b32343"
});

const KNOWN_FLAGS = new Set([
  "--version",
  "--verify-stage",
  "--self-test",
  "--audit-form",
  "--fault-abort-check",
  "--push-github-pc",
  "--dry-run",
  "--out-json",
  "--manifest"
]);

function emitJson(obj) {
  process.stdout.write(JSON.stringify(obj, null, 2) + "\n");
}

function failSec(code, detail) {
  emitJson({ schema_version: CLI_SCHEMA, ok: false, error_code: code, detail });
  process.exit(2);
}

function preImportEnvCheck() {
  for (const k of PAID_GPU_ENV_KEYS) {
    const v = process.env[k];
    if (v !== undefined && String(v).trim() !== "") {
      failSec("PAID_GPU_ENV_FORBIDDEN", `forbidden env key set: ${k}`);
    }
  }
}

function preImportFlagCheck(argv) {
  for (const raw of argv) {
    const low = String(raw).trim().toLowerCase();
    for (const pref of FORBIDDEN_CLI_SECRET_FLAGS) {
      if (low === pref || low.startsWith(pref + "=")) {
        failSec("CLI_SECRET_FLAG_FORBIDDEN", `forbidden CLI flag: ${pref}`);
      }
    }
  }
}

function preImportReadNoFollow(filePath) {
  let lst;
  try {
    lst = fs.lstatSync(filePath);
  } catch (err) {
    failSec("COMPANION_OPEN_FAILED", `${path.basename(filePath)}: ${err.code || err.message}`);
  }
  if (lst.isSymbolicLink()) failSec("COMPANION_SYMLINK_FORBIDDEN", path.basename(filePath));
  if (!lst.isFile()) failSec("COMPANION_NON_REGULAR", path.basename(filePath));
  if (process.platform !== "win32" && (lst.mode & 0o002) !== 0) {
    failSec("COMPANION_WORLD_WRITABLE", path.basename(filePath));
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) failSec("COMPANION_NON_REGULAR", path.basename(filePath));
    if (process.platform !== "win32" && (fst.mode & 0o002) !== 0) {
      failSec("COMPANION_WORLD_WRITABLE", path.basename(filePath));
    }
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function preImportVerifyPins() {
  for (const [rel, expected] of Object.entries(COMPANION_SHA256_PINS)) {
    const full = path.join(STAGE_DIR, ...rel.split("/"));
    const buf = preImportReadNoFollow(full);
    const actual = crypto.createHash("sha256").update(buf).digest("hex");
    if (!crypto.timingSafeEqual(Buffer.from(actual, "ascii"), Buffer.from(expected, "ascii"))) {
      failSec("COMPANION_PIN_MISMATCH", `pin mismatch on ${rel}`);
    }
  }
}

function parseCliArgs(argv) {
  const opts = {
    version: false,
    verifyStage: false,
    selfTest: false,
    auditForm: false,
    faultAbortCheck: false,
    pushGithubPc: false,
    dryRun: false,
    outJson: "",
    manifest: ""
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!KNOWN_FLAGS.has(a)) failSec("CLI_ARGUMENT_INVALID", `unknown argument: ${a}`);
    if (a === "--version") opts.version = true;
    else if (a === "--verify-stage") opts.verifyStage = true;
    else if (a === "--self-test") opts.selfTest = true;
    else if (a === "--audit-form") opts.auditForm = true;
    else if (a === "--fault-abort-check") opts.faultAbortCheck = true;
    else if (a === "--push-github-pc") opts.pushGithubPc = true;
    else if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--out-json") {
      if (i + 1 >= argv.length) failSec("CLI_ARGUMENT_INVALID", "--out-json requires a value");
      opts.outJson = argv[++i];
    } else if (a === "--manifest") {
      if (i + 1 >= argv.length) failSec("CLI_ARGUMENT_INVALID", "--manifest requires a value");
      opts.manifest = argv[++i];
    }
  }
  return opts;
}

function auditIliadFormManifest(manifest, stageDir, sec) {
  const errors = [];
  const fields = Array.isArray(manifest?.google_form_13_fields) ? manifest.google_form_13_fields : [];
  if (fields.length !== 13) errors.push(`FORM_FIELDS_NOT_13:${fields.length}`);

  const byId = new Map(fields.map((f) => [String(f.entry_id || ""), f]));
  const reqIds = [
    "entry.370494448",
    "entry.1888228514",
    "entry.94907615",
    "entry.1506086946",
    "entry.332447061",
    "entry.1111377408",
    "entry.818236607",
    "entry.1390910595",
    "entry.965903105"
  ];
  for (const rid of reqIds) {
    const f = byId.get(rid);
    if (!f) {
      errors.push(`MISSING_REQUIRED_ENTRY:${rid}`);
      continue;
    }
    if (Array.isArray(f.value)) {
      if (f.value.length === 0) errors.push(`EMPTY_CHECKBOX_ENTRY:${rid}`);
      const allowed = new Set(f.allowed_options || []);
      for (const opt of f.value) {
        if (!allowed.has(opt)) errors.push(`INVALID_CHECKBOX_OPTION:${rid}:${opt}`);
      }
    } else if (!String(f.value || "").trim()) {
      errors.push(`EMPTY_REQUIRED_ENTRY:${rid}`);
    }
    if (f.max_words) {
      const wc = String(f.value || "").trim().split(/\s+/).filter(Boolean).length;
      if (wc > f.max_words) errors.push(`WORD_LIMIT_EXCEEDED:${rid}:${wc}>${f.max_words}`);
    }
  }

  for (const urlId of ["entry.94907615", "entry.332447061"]) {
    const u = String(byId.get(urlId)?.value || "").trim();
    if (!u.startsWith("https://") || !u.endsWith(".pdf")) errors.push(`URL_NOT_HTTPS_PDF:${urlId}:${u}`);
    if (/wetransfer\.com|transfer\.sh|file\.io|tmpfiles\.org/i.test(u)) errors.push(`EXPIRING_HOST_FORBIDDEN:${urlId}`);
  }

  // Verify BOTH PDFs on disk match manifest SHA-256 and have 0 bytes > 0x7F
  for (const pdfKey of ["proposal_pdf", "cv_pdf"]) {
    const info = manifest?.[pdfKey];
    if (!info?.relpath || !info?.sha256) {
      errors.push(`MISSING_PDF_BLOCK:${pdfKey}`);
      continue;
    }
    const p = path.join(stageDir, ...String(info.relpath).split("/"));
    const buf = sec.readRegularFileNoFollow(p);
    const actualSha = sec.sha256Buf(buf);
    if (actualSha !== String(info.sha256).toLowerCase()) {
      errors.push(`PDF_SHA256_MISMATCH:${pdfKey}`);
    }
    let nonAscii = 0;
    for (const b of buf) if (b > 127) nonAscii += 1;
    if (nonAscii > 0) errors.push(`PDF_NON_ASCII_MOJIBAKE:${pdfKey}:${nonAscii}`);
    const hits = sec.scanOutOfScopeDomainTerms(buf.toString("latin1"));
    if (hits.length > 0) errors.push(`PDF_OUT_OF_SCOPE:${pdfKey}:${hits.join(",")}`);
  }

  const mHits = sec.scanOutOfScopeDomainTerms(JSON.stringify(manifest));
  if (mHits.length > 0) errors.push(`MANIFEST_OUT_OF_SCOPE:${mHits.join(",")}`);

  return {
    ok: errors.length === 0,
    fields_verified: fields.length,
    required_fields_verified: reqIds.length,
    overview_words: String(byId.get("entry.818236607")?.value || "").trim().split(/\s+/).filter(Boolean).length,
    why_matters_words: String(byId.get("entry.1390910595")?.value || "").trim().split(/\s+/).filter(Boolean).length,
    errors
  };
}

async function runSelfTest(eng, sec, healthMod, mcpMod) {
  const cal = eng.computeCalibrationDecomposition([
    { prob: 0.2, label: 0 }, { prob: 0.2, label: 0 }, { prob: 0.2, label: 0 }, { prob: 0.2, label: 0 }, { prob: 0.2, label: 1 },
    { prob: 0.8, label: 1 }, { prob: 0.8, label: 1 }, { prob: 0.8, label: 1 }, { prob: 0.8, label: 1 }, { prob: 0.8, label: 0 }
  ]);
  const pert = eng.computePerturbationGap([
    ...Array.from({ length: 6 }, () => ({ orig_correct: 1, pert_correct: 1 })),
    ...Array.from({ length: 12 }, () => ({ orig_correct: 1, pert_correct: 0 })),
    ...Array.from({ length: 2 }, () => ({ orig_correct: 0, pert_correct: 0 }))
  ]);

  const leakySrc = sec.readRegularFileNoFollow(path.join(STAGE_DIR, "fixtures", "sample_leaky_eval_harness.py")).toString("utf8");
  const hardSrc = sec.readRegularFileNoFollow(path.join(STAGE_DIR, "fixtures", "sample_hardened_eval_harness.py")).toString("utf8");
  const leakyAud = eng.auditEvalHarnessSource(leakySrc, "sample_leaky_eval_harness.py");
  const hardAud = eng.auditEvalHarnessSource(hardSrc, "sample_hardened_eval_harness.py");
  const sarif = eng.toSarifReport(leakyAud);

  // Verify comment stripping preserves URLs and strips JS //, /* */, and Python #
  const commentProbe = [
    'const url = "https://example.com//keep#anchor";',
    '// eval("bad")',
    '/* subprocess.run("x", shell=True) */',
    '# eval("bad_py") os.getenv("EVAL_MODE") task_id == "X"'
  ].join("\n");
  const stripped = eng.stripCommentsPreserveLines(commentProbe);
  const urlPreserved = stripped.includes('"https://example.com//keep#anchor"');
  const commentAud = eng.auditEvalHarnessSource(commentProbe, "comments.py");

  // Direct in-process CF Pages Worker verification
  const hResp = healthMod.onRequestGet();
  const hJson = await hResp.json();
  const gResp = mcpMod.onRequestGet();
  const badJsonResp = await mcpMod.onRequestPost({ request: new Request("https://evaltrace-mcp.pages.dev/mcp", { method: "POST", body: "{not-json" }) });
  const listResp = await mcpMod.onRequestPost({
    request: new Request("https://evaltrace-mcp.pages.dev/mcp", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })
    })
  });
  const listJson = await listResp.json();

  const callCalResp = await mcpMod.onRequestPost({
    request: new Request("https://evaltrace-mcp.pages.dev/mcp", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "compute_calibration_decomposition", arguments: {} } })
    })
  });
  const callCalJson = await callCalResp.json();

  const ok = (
    cal.murphy_identity_abs_error < 1e-9 &&
    cal.murphy_reliability === 0 &&
    cal.ece === 0 &&
    pert.delta_pert === 0.6 &&
    pert.mcnemar_p_value < 0.005 &&
    leakyAud.findings_count >= 6 &&
    hardAud.findings_count === 0 &&
    hardAud.score === 100 &&
    urlPreserved &&
    commentAud.findings_count === 0 &&
    sarif.version === "2.1.0" &&
    hResp.status === 200 &&
    hJson.ok === true &&
    gResp.status === 405 &&
    gResp.headers.get("Allow") === "POST" &&
    badJsonResp.status === 400 &&
    listJson.result.tools.length === 4 &&
    callCalJson.result.structuredContent.murphy_identity_abs_error < 1e-9
  );

  return {
    ok,
    murphy_identity_abs_error: cal.murphy_identity_abs_error,
    pert_delta: pert.delta_pert,
    pert_mcnemar_p: pert.mcnemar_p_value,
    leaky_findings: leakyAud.findings_count,
    hardened_findings: hardAud.findings_count,
    hardened_score: hardAud.score,
    url_preserved: urlPreserved,
    comment_fp: commentAud.findings_count,
    sarif_version: sarif.version,
    worker_health_status: hResp.status,
    worker_mcp_get_status: gResp.status,
    worker_bad_json_status: badJsonResp.status,
    worker_tools_count: listJson.result.tools.length
  };
}

async function main() {
  const argv = process.argv.slice(2);
  preImportEnvCheck();
  preImportFlagCheck(argv);
  preImportVerifyPins();

  const eng = await import(pathToFileURL(path.join(STAGE_DIR, "lib", "evaltrace_edge_engine.mjs")).href);
  const sec = await import(pathToFileURL(path.join(STAGE_DIR, "lib", "evaltrace_security_guard.mjs")).href);
  const healthMod = await import(pathToFileURL(path.join(STAGE_DIR, "functions", "health.js")).href);
  const mcpMod = await import(pathToFileURL(path.join(STAGE_DIR, "functions", "mcp.js")).href);

  if (argv.length === 0) {
    emitJson({ schema_version: CLI_SCHEMA, ok: false, status: "HOLD_NO_ACTION_SPECIFIED", version: CLI_VERSION });
    process.exit(3);
  }

  const opts = parseCliArgs(argv);
  const activeModes = [opts.version, opts.verifyStage, opts.selfTest, opts.auditForm, opts.faultAbortCheck, opts.pushGithubPc].filter(Boolean).length;
  if (activeModes === 0) {
    emitJson({ schema_version: CLI_SCHEMA, ok: false, status: "HOLD_NO_ACTION_SPECIFIED", version: CLI_VERSION });
    process.exit(3);
  }

  try {
    if (opts.version) {
      const payload = {
        schema_version: CLI_SCHEMA,
        ok: true,
        version: CLI_VERSION,
        companion_pins_verified: Object.keys(COMPANION_SHA256_PINS).length,
        paid_gpu_env_keys_guarded: PAID_GPU_ENV_KEYS.length
      };
      if (opts.outJson) payload.out_json = sec.atomicWriteJsonSafe(opts.outJson, payload, STAGE_DIR);
      emitJson(payload);
      process.exit(0);
    }

    if (opts.pushGithubPc) {
      if (process.platform !== "win32") {
        failSec("RULE_107_1_PC_HOME_IP_WIN32_REQUIRED", "GitHub push is strictly blocked on non-Windows VPS hosts.");
      }
      if (!opts.dryRun) {
        emitJson({ schema_version: CLI_SCHEMA, ok: false, status: "HOLD_DRY_RUN_REQUIRED_IN_STAGE_CLI" });
        process.exit(3);
      }
      const man = sec.verifySha256SumsManifest(STAGE_DIR);
      const payload = {
        schema_version: CLI_SCHEMA,
        mode: "push_github_pc_dry_run",
        ok: Boolean(man.ok),
        platform: process.platform,
        target_repo: "duongynhi000006-tech/evaltrace-mcp",
        tracked_files: man.entries_verified,
        sha256sums_sha256: man.manifest_sha256
      };
      if (opts.outJson) payload.out_json = sec.atomicWriteJsonSafe(opts.outJson, payload, STAGE_DIR);
      emitJson(payload);
      process.exit(man.ok ? 0 : 3);
    }

    if (opts.verifyStage) {
      const man = sec.verifySha256SumsManifest(STAGE_DIR);
      const checkAsciiTargets = [
        "LICENSE",
        "package.json",
        "README.md",
        "docs/ARCHITECTURE_AND_FALSIFICATION_PROTOCOL.md",
        "docs/ILIAD_35K_PORTAL_APPLICATION.md",
        "public/_headers",
        "public/index.html",
        "public/.well-known/mcp/server-card.json",
        "public/EvalTrace_MCP_Iliad_Research_Proposal.pdf",
        "public/Nguyen_Quang_Huy_AI_Safety_Research_CV.pdf",
        "manifests/iliad_35k_evaltrace_form_manifest.json"
      ];
      const asciiIssues = [];
      const domainLeaks = [];
      for (const rel of checkAsciiTargets) {
        const buf = sec.readRegularFileNoFollow(path.join(STAGE_DIR, ...rel.split("/")));
        if (buf.includes(Buffer.from("\r\n"))) asciiIssues.push(`CRLF:${rel}`);
        for (const b of buf) {
          if (b > 127) {
            asciiIssues.push(`NON_ASCII:${rel}`);
            break;
          }
        }
        const hits = sec.scanOutOfScopeDomainTerms(buf.toString("latin1"));
        if (hits.length > 0) domainLeaks.push(`${rel}:${hits.join(",")}`);
      }

      const ok = Boolean(man.ok) && man.entries_verified === 22 && asciiIssues.length === 0 && domainLeaks.length === 0;
      const payload = {
        schema_version: CLI_SCHEMA,
        mode: "verify_stage",
        ok,
        version: CLI_VERSION,
        companion_pins_verified: Object.keys(COMPANION_SHA256_PINS).length,
        manifest: man,
        pure_ascii_lf_issues: asciiIssues,
        out_of_scope_domain_leaks: domainLeaks
      };
      if (opts.outJson) payload.out_json = sec.atomicWriteJsonSafe(opts.outJson, payload, STAGE_DIR);
      emitJson(payload);
      process.exit(ok ? 0 : 3);
    }

    if (opts.selfTest) {
      const res = await runSelfTest(eng, sec, healthMod, mcpMod);
      const payload = { schema_version: CLI_SCHEMA, mode: "self_test", version: CLI_VERSION, ...res };
      if (opts.outJson) payload.out_json = sec.atomicWriteJsonSafe(opts.outJson, payload, STAGE_DIR);
      emitJson(payload);
      process.exit(res.ok ? 0 : 3);
    }

    if (opts.auditForm) {
      const mPath = opts.manifest ? opts.manifest : path.join(STAGE_DIR, "manifests", "iliad_35k_evaltrace_form_manifest.json");
      const mObj = JSON.parse(sec.readRegularFileNoFollow(mPath).toString("utf8"));
      const res = auditIliadFormManifest(mObj, STAGE_DIR, sec);
      const payload = { schema_version: CLI_SCHEMA, mode: "audit_form", version: CLI_VERSION, ...res };
      if (opts.outJson) payload.out_json = sec.atomicWriteJsonSafe(opts.outJson, payload, STAGE_DIR);
      emitJson(payload);
      process.exit(res.ok ? 0 : 3);
    }

    if (opts.faultAbortCheck) {
      const baseManifest = JSON.parse(
        sec.readRegularFileNoFollow(path.join(STAGE_DIR, "manifests", "iliad_35k_evaltrace_form_manifest.json")).toString("utf8")
      );
      const mWords = structuredClone(baseManifest);
      mWords.google_form_13_fields.find((f) => f.entry_id === "entry.818236607").value = Array.from({ length: 105 }, () => "word").join(" ");
      const r1 = auditIliadFormManifest(mWords, STAGE_DIR, sec);

      const mSha = structuredClone(baseManifest);
      mSha.proposal_pdf.sha256 = "0".repeat(64);
      const r2 = auditIliadFormManifest(mSha, STAGE_DIR, sec);

      const mChk = structuredClone(baseManifest);
      mChk.google_form_13_fields.find((f) => f.entry_id === "entry.965903105").value = ["Invalid Option"];
      const r3 = auditIliadFormManifest(mChk, STAGE_DIR, sec);

      const mExp = structuredClone(baseManifest);
      mExp.google_form_13_fields.find((f) => f.entry_id === "entry.332447061").value = "https://wetransfer.com/prop.pdf";
      const r4 = auditIliadFormManifest(mExp, STAGE_DIR, sec);

      const mOos = structuredClone(baseManifest);
      mOos.google_form_13_fields.find((f) => f.entry_id === "entry.1307126532").value = "Solidity DeFi smart contract";
      const r5 = auditIliadFormManifest(mOos, STAGE_DIR, sec);

      let badProbBlocked = false;
      try {
        eng.computeCalibrationDecomposition([{ prob: 1.5, label: 1 }]);
      } catch {
        badProbBlocked = true;
      }

      const traps = {
        word_limit_100_exceeded_blocked: !r1.ok && r1.errors.some((e) => e.includes("WORD_LIMIT_EXCEEDED")),
        pdf_sha256_mismatch_blocked: !r2.ok && r2.errors.some((e) => e.includes("PDF_SHA256_MISMATCH")),
        invalid_checkbox_option_blocked: !r3.ok && r3.errors.some((e) => e.includes("INVALID_CHECKBOX_OPTION")),
        expiring_pdf_host_blocked: !r4.ok && r4.errors.some((e) => e.includes("EXPIRING_HOST_FORBIDDEN")),
        out_of_scope_domain_blocked: !r5.ok && r5.errors.some((e) => e.includes("MANIFEST_OUT_OF_SCOPE")),
        invalid_probability_blocked: badProbBlocked
      };
      const allBlocked = Object.values(traps).every(Boolean);
      const payload = {
        schema_version: CLI_SCHEMA,
        status: allBlocked ? "FAULT_TRAPS_BLOCKED" : "FAULT_TRAP_BYPASSED",
        ok: false,
        all_traps_blocked: allBlocked,
        traps_tested: Object.keys(traps).length,
        results: traps
      };
      if (opts.outJson) payload.out_json = sec.atomicWriteJsonSafe(opts.outJson, payload, STAGE_DIR);
      emitJson(payload);
      process.exit(allBlocked ? 3 : 2);
    }
  } catch (err) {
    if (err && err.code && err.name !== "SyntaxError") {
      failSec(String(err.code), String(err.detail || err.message));
    }
    failSec("RUNTIME_SECURITY_ERROR", String(err?.message || err));
  }
}

main();
