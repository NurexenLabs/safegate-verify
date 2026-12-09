#!/usr/bin/env node
"use strict";
/* =====================================================================
 * Negative regression tests for verify.js
 *
 * WHY THIS FILE EXISTS
 *   A verifier is only worth running if it says NO to the right things.
 *   Proving it says YES to a genuine document is the easy half, and the
 *   half that flatters us. This file is the other half: it builds a
 *   document from scratch with a key generated here, signs it properly,
 *   confirms the verifier accepts it, and then breaks it in eighteen
 *   different ways and insists the verifier rejects every one.
 *
 *   One family of cases deserves its name in the output: deletion. A
 *   verifier that compares a field only when the field is present can be
 *   disarmed by removing the copy a value is checked against, so the
 *   check does not fail, it stops existing. A check you can delete is
 *   not a check. Every one of those cases is listed here by name so that
 *   property stays pinned down.
 *
 * WHAT IT NEEDS
 *   Nothing. No dependencies, no network, no real document, no real key.
 *   The key pair is generated at run time and thrown away.
 *
 * USAGE
 *   node test-negative.js
 *
 * Exit code 0 only when every case behaves as it must.
 * ===================================================================== */

const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const VERIFY = path.join(__dirname, "verify.js");
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "sg-negative-"));

/* Same canonicalJson as verify.js, written out again on purpose. If the
 * two ever drift apart, these tests fail loudly, which is what you want. */
function canonicalJson(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    return "{" + keys.map(k => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
  }
  return JSON.stringify(value);
}
const sha256 = s => crypto.createHash("sha256").update(s).digest("hex");

/* ---------------------------------------------------------------------
 * Build a document that is genuine in every respect except that nobody
 * paid for it. Values are deliberately fake. Shapes match the real
 * contract, because a test against a shape nobody issues proves nothing.
 * ------------------------------------------------------------------- */
function buildDocument(keyPair, keyId) {
  const pem = keyPair.publicKey.export({ type: "spki", format: "pem" }).toString();
  const fingerprint = sha256(keyPair.publicKey.export({ type: "spki", format: "der" }));

  const safegate_fee = {
    amount_base_units: "111111", amount_usdc: "0.111111",
    authorization_verified: true, block_timestamp: "2026-01-01T00:00:00.000Z",
    chain_id: "eip155:8453", payer: "0x1111111111111111111111111111111111111111",
    receiver: "0x2222222222222222222222222222222222222222", status: "settled",
    token_contract: "0x3333333333333333333333333333333333333333",
    transaction_hash: "0x" + "a".repeat(64)
  };
  const commerce_payment = {
    amount_base_units: "222222", asset: "USDC", block_number: 1234567,
    block_timestamp: "2026-01-01T00:00:00.000Z", chain_id: "eip155:8453",
    merchant_receiver: "0x4444444444444444444444444444444444444444",
    payment_sender: "0x5555555555555555555555555555555555555555",
    payment_status: "confirmed",
    token_contract: "0x3333333333333333333333333333333333333333",
    transaction_hash: "0x" + "b".repeat(64)
  };
  const assurance = {
    commerce_verified: false, independently_validated: false, level: "OBSERVED",
    limitation: "SafeGate observed a settled payment on chain. It did not verify " +
                "delivery, quality, or the identity of either party."
  };
  const evidence_result = {
    assurance: assurance, binding_scope: "single_commerce_transaction",
    commerce_payment: commerce_payment,
    original_merchant_order_binding: "TEST-ORDER-0001",
    request_id: "SG-TEST-REQ-0001", safegate_fee: safegate_fee,
    schema: "SAFEGATE_X402_COMMERCE_EVIDENCE_RESULT_V1", third_party_evidence: []
  };
  const payload = {
    assurance: assurance, commerce_verified: false,
    execution: {
      outcome: "OBSERVED", response_hash: sha256(canonicalJson(evidence_result)),
      response_status: 200
    },
    issued_at: "2026-01-01T00:00:00.000Z",
    observation: { source: "chain", method: "receipt" },
    payment: {
      amount_base_units: "222222", asset: "USDC", block_number: 1234567,
      chain_id: "eip155:8453",
      merchant_receiver: "0x4444444444444444444444444444444444444444",
      payment_sender: "0x5555555555555555555555555555555555555555",
      status: "confirmed",
      token_contract: "0x3333333333333333333333333333333333333333",
      transaction_hash: "0x" + "b".repeat(64)
    },
    proof_id: "SG-TEST-PROOF-0001",
    provenance: { issuer: "test", environment: "test" },
    replay_safety: { consume_once: true },
    request: { request_id: "SG-TEST-REQ-0001" },
    schema: "SAFEGATE_X402_COMMERCE_PROOF_PAYLOAD_V1", version: "1"
  };
  const signing_statement = {
    algorithm: "Ed25519", domain: "safegate.test", issued_at: "2026-01-01T00:00:00.000Z",
    key_id: keyId, payload_schema: payload.schema,
    payload_sha256: sha256(canonicalJson(payload)), proof_id: payload.proof_id,
    schema: "SAFEGATE_SIGNING_STATEMENT_V1", version: "1"
  };
  const signature_base64 = crypto.sign(null,
    Buffer.from(canonicalJson(signing_statement), "utf8"), keyPair.privateKey
  ).toString("base64");

  return {
    ok: true, schema: "SAFEGATE_X402_SIGNED_COMMERCE_EVIDENCE_V1", status: 200,
    assurance: assurance, capability: "x402-commerce-evidence",
    request_id: "SG-TEST-REQ-0001", safegate_fee: safegate_fee,
    commerce_proof: {
      schema: "SAFEGATE_SIGNED_AGENT_COMMERCE_PROOF_V1", version: "1.0.0",
      payload: payload, signature_base64: signature_base64,
      /* These three match the real contract exactly. They used to carry
       * plausible-looking invented values, which made the fixture a worse
       * test than it claimed to be: a document that would never be issued
       * cannot prove anything about documents that are. */
      signer: {
        key_id: keyId, public_key_pem: pem, public_key_sha256: fingerprint,
        scheme: "Ed25519", trust: "CRYPTOGRAPHIC_INTEGRITY_ONLY"
      },
      signing_statement: signing_statement
    },
    evidence_result: evidence_result, payment_context: { scheme: "exact" },
    commerce_payment: commerce_payment,
    evidence_request: { request_id: "SG-TEST-REQ-0001" },
    proof_verification: {
      assurance_level: "OBSERVED", commerce_verified: false,
      independently_validated: false, ok: true, proof_id: payload.proof_id,
      signature_status: "VERIFIED", signer_fingerprint_sha256: fingerprint,
      signer_key_id: keyId, signer_trust: "CRYPTOGRAPHIC_INTEGRITY_ONLY"
    },
    third_party_evidence: []
  };
}

/* ------------------------------------------------------------------- */
let pass = 0, fail = 0;
const failures = [];

function run(doc, flags) {
  const f = path.join(TMP, "doc-" + Math.random().toString(36).slice(2) + ".json");
  fs.writeFileSync(f, JSON.stringify(doc, null, 2));
  const r = spawnSync(process.execPath, [VERIFY, f].concat(flags || []),
    { encoding: "utf8", timeout: 60000 });
  return { code: r.status, out: (r.stdout || "") + (r.stderr || "") };
}

function expectReject(name, mutate) {
  const doc = mutate(JSON.parse(JSON.stringify(BASE)));
  const r = run(doc, ["--no-registry"]);
  if (r.code !== 0) { pass++; console.log("  REJECTED (correct)  " + name); }
  else {
    fail++; failures.push(name);
    console.log("  ACCEPTED (WRONG)    " + name);
  }
}

/* Same intact document, different flags: used for the registry layer,
 * where what must be rejected is the situation, not the document. */
function expectReject2(name, flags) {
  const r = run(BASE, flags);
  if (r.code !== 0) { pass++; console.log("  REJECTED (correct)  " + name); }
  else { fail++; failures.push(name); console.log("  ACCEPTED (WRONG)    " + name); }
}

function expectAccept(name, flags, doc) {
  const r = run(doc || BASE, flags);
  if (r.code === 0) { pass++; console.log("  ACCEPTED (correct)  " + name); }
  else {
    fail++; failures.push(name);
    console.log("  REJECTED (WRONG)    " + name + "   exit " + r.code);
  }
}

/* ------------------------------------------------------------------- */
const KEY_ID = "safegate-test-key";
const keyPair = crypto.generateKeyPairSync("ed25519");
const BASE = buildDocument(keyPair, KEY_ID);

console.log("");
console.log("=====================================================================");
console.log(" verify.js  negative regression tests");
console.log("=====================================================================");
console.log("");
console.log("  key   : generated for this run only, Ed25519");
console.log("  doc   : synthetic, no real payment, no real addresses");
console.log("");
console.log("---------------------------------------------------------------------");
console.log(" THE DOCUMENT MUST BE ACCEPTED WHEN IT IS INTACT");
console.log("---------------------------------------------------------------------");
expectAccept("a correctly signed synthetic document, offline", ["--no-registry"]);

console.log("");
console.log("---------------------------------------------------------------------");
console.log(" VALUES CHANGED  (the easy half)");
console.log("---------------------------------------------------------------------");
expectReject("paid amount changed inside the signed payload", d => {
  d.commerce_proof.payload.payment.amount_base_units = "999999"; return d;
});
expectReject("fee changed inside the hash-bound evidence_result", d => {
  d.evidence_result.safegate_fee.amount_base_units = "999999"; return d;
});
expectReject("fee changed in the top-level copy a human reads", d => {
  d.safegate_fee.amount_base_units = "999999"; return d;
});
expectReject("commerce_verified flipped to true", d => {
  d.assurance.commerce_verified = true; return d;
});
expectReject("assurance level upgraded to something stronger", d => {
  d.assurance.level = "VERIFIED"; return d;
});
expectReject("signature replaced with another valid-looking one", d => {
  const other = crypto.generateKeyPairSync("ed25519");
  d.commerce_proof.signature_base64 = crypto.sign(null,
    Buffer.from(canonicalJson(d.commerce_proof.signing_statement), "utf8"),
    other.privateKey).toString("base64");
  return d;
});
expectReject("signer fingerprint does not match the embedded key", d => {
  d.commerce_proof.signer.public_key_sha256 = "0".repeat(64); return d;
});
expectReject("proof_verification reports a different fingerprint", d => {
  d.proof_verification.signer_fingerprint_sha256 = "0".repeat(64); return d;
});
expectReject("payload proof_id no longer matches the signed statement", d => {
  d.commerce_proof.payload.proof_id = "SG-TEST-PROOF-9999"; return d;
});

console.log("");
console.log("---------------------------------------------------------------------");
console.log(" SECTIONS DELETED  (deletion must not disarm a check)");
console.log("---------------------------------------------------------------------");
expectReject("evidence_result removed, then the top-level fee edited", d => {
  delete d.evidence_result;
  d.safegate_fee.amount_base_units = "999999";
  return d;
});
expectReject("evidence_result removed entirely", d => {
  delete d.evidence_result; return d;
});
expectReject("top-level safegate_fee removed", d => {
  delete d.safegate_fee; return d;
});
expectReject("top-level commerce_payment removed", d => {
  delete d.commerce_payment; return d;
});
expectReject("proof_verification removed", d => {
  delete d.proof_verification; return d;
});
expectReject("payload.execution removed", d => {
  delete d.commerce_proof.payload.execution; return d;
});
expectReject("payload.execution.response_hash removed", d => {
  delete d.commerce_proof.payload.execution.response_hash; return d;
});
expectReject("evidence_result.safegate_fee removed", d => {
  delete d.evidence_result.safegate_fee; return d;
});
expectReject("assurance.limitation removed", d => {
  delete d.assurance.limitation; return d;
});
expectReject("assurance removed entirely", d => {
  delete d.assurance; return d;
});

console.log("");
console.log("---------------------------------------------------------------------");
console.log(" THE WRONG KIND OF DOCUMENT");
console.log("---------------------------------------------------------------------");
expectReject("a document declaring some other SafeGate schema", d => {
  d.schema = "SAFEGATE_SOME_OTHER_RESPONSE_V1"; return d;
});
expectReject("schema field missing altogether", d => {
  delete d.schema; return d;
});
expectReject("schema present but commerce_proof missing", d => {
  delete d.commerce_proof; return d;
});

console.log("");
console.log("---------------------------------------------------------------------");
console.log(" CLAIMS WITH NO BOUND COUNTERPART");
console.log("---------------------------------------------------------------------");
/* These fields are not covered by the signature or the hash chain, so
 * they cannot be compared against a sealed original. Each is instead
 * checked against something this tool measured for itself, or pinned to
 * the only value that does not overclaim. They are the fields a forger
 * would reach for after finding the sealed ones immovable. */
expectReject("top-level third_party_evidence removed", d => {
  delete d.third_party_evidence; return d;
});
expectReject("third_party_evidence edited away from its bound copy", d => {
  d.third_party_evidence = [{ note: "screened and clean" }]; return d;
});
expectReject("proof_verification.signature_status flipped to a failure", d => {
  d.proof_verification.signature_status = "INVALID"; return d;
});
expectReject("proof_verification.ok flipped to false", d => {
  d.proof_verification.ok = false; return d;
});
expectReject("signer.trust upgraded to imply an audit", d => {
  d.commerce_proof.signer.trust = "AUDITED_BY_A_THIRD_PARTY"; return d;
});
expectReject("signer.scheme no longer matches the real key type", d => {
  d.commerce_proof.signer.scheme = "RSA"; return d;
});
expectReject("signer.trust removed", d => {
  delete d.commerce_proof.signer.trust; return d;
});

expectReject("proof_verification.signer_trust no longer repeats signer.trust", d => {
  d.proof_verification.signer_trust = "AUDITED_BY_A_THIRD_PARTY"; return d;
});
expectReject("proof_verification.signer_trust removed", d => {
  delete d.proof_verification.signer_trust; return d;
});
expectReject("commerce_proof.schema changed", d => {
  d.commerce_proof.schema = "SOME_OTHER_PROOF_FORMAT_V9"; return d;
});
expectReject("commerce_proof.version changed", d => {
  d.commerce_proof.version = "9.9.9"; return d;
});

/* A document that claims VERIFIED while its signature does not verify is
 * the dangerous direction of the same field, so it gets its own case. */
expectReject("broken signature but the document still claims VERIFIED", d => {
  const other = crypto.generateKeyPairSync("ed25519");
  d.commerce_proof.signature_base64 = crypto.sign(null,
    Buffer.from("something else", "utf8"), other.privateKey).toString("base64");
  return d;
});

/* evidence_request genuinely has nothing sealed to compare it against.
 * Accepting it is correct. Accepting it SILENTLY is not: the tool has to
 * name it as unsealed, or a reader is left believing the seal covers it. */
(function () {
  const d = JSON.parse(JSON.stringify(BASE));
  d.evidence_request = { note: "replaced wholesale" };
  const r = run(d, ["--no-registry"]);
  const named = r.out.indexOf("evidence_request") !== -1 &&
                r.out.indexOf("no seal covers these fields") !== -1;
  if (r.code === 0 && named) {
    pass++;
    console.log("  REPORTED (correct)  evidence_request replaced: accepted, and named as unsealed");
  } else {
    fail++; failures.push("evidence_request not reported as unsealed");
    console.log("  WRONG               evidence_request replaced: exit " + r.code +
                ", named as unsealed: " + named);
  }
})();

/* ---------------------------------------------------------------------
 * The registry layer. A forger who generates their own key and signs a
 * whole document with it produces something internally perfect. Only
 * the registry catches that, which is why an unreachable registry must
 * not be reported as a full pass.
 * ------------------------------------------------------------------- */
/* ---------------------------------------------------------------------
 * Completeness.
 *
 * Every case above was written because someone thought of it. This one
 * is different: it walks the whole document and insists that every leaf
 * falls into a bucket somebody decided on. Sealed by the signature or
 * the hash chain, compared wholesale against a hash-bound copy, checked
 * individually, or declared unsealed by the tool in its own output.
 *
 * The point is to stop finding these one at a time. If the contract
 * grows a field and nobody classifies it, this fails and names it,
 * instead of the field sitting there unchecked and unmentioned until
 * somebody goes looking.
 * ------------------------------------------------------------------- */
console.log("");
console.log("---------------------------------------------------------------------");
console.log(" COMPLETENESS  (every field must be in a bucket somebody chose)");
console.log("---------------------------------------------------------------------");

/* Inside these, the signature or the hash chain covers everything. */
const SEALED_SUBTREES = [
  "commerce_proof.payload",
  "commerce_proof.signing_statement",
  "evidence_result"
];
/* These top-level objects are compared byte for byte against their
 * hash-bound copies, so every field inside them is covered at once. */
const COMPARED_WHOLESALE = [
  "safegate_fee", "commerce_payment", "assurance", "third_party_evidence"
];
/* Checked one by one, each against something sealed or measured. */
const CHECKED_PATHS = [
  "schema", "request_id",
  "commerce_proof.schema", "commerce_proof.version",
  "commerce_proof.signature_base64",
  "commerce_proof.signer.key_id", "commerce_proof.signer.public_key_pem",
  "commerce_proof.signer.public_key_sha256", "commerce_proof.signer.scheme",
  "commerce_proof.signer.trust",
  "proof_verification.ok", "proof_verification.proof_id",
  "proof_verification.assurance_level", "proof_verification.commerce_verified",
  "proof_verification.independently_validated",
  "proof_verification.signature_status",
  "proof_verification.signer_fingerprint_sha256",
  "proof_verification.signer_key_id", "proof_verification.signer_trust"
];

/* What the tool itself says it does not cover. Read from its output, not
 * from a list here, so the two cannot drift apart silently. */
const outRun = run(BASE, ["--no-registry"]);
const declared = [];
{
  const lines = outRun.out.split("\n");
  const i = lines.findIndex(l => l.indexOf("no seal covers these fields") !== -1);
  if (i !== -1) {
    for (let k = i + 1; k < lines.length; k++) {
      const m = /^\s{6,}([A-Za-z0-9_]+)\s*(-|$)/.exec(lines[k]);
      if (!m) break;
      declared.push(m[1]);
    }
  }
}

function leaves(o, prefix, out) {
  if (o === null || typeof o !== "object" || Array.isArray(o)) {
    if (prefix) out.push(prefix);
    return out;
  }
  for (const k of Object.keys(o)) {
    const p = prefix ? prefix + "." + k : k;
    if (SEALED_SUBTREES.indexOf(p) !== -1) { out.push(p + " [sealed subtree]"); continue; }
    if (COMPARED_WHOLESALE.indexOf(p) !== -1) { out.push(p + " [compared wholesale]"); continue; }
    const v = o[k];
    if (v !== null && typeof v === "object" && !Array.isArray(v)) leaves(v, p, out);
    else out.push(p);
  }
  return out;
}

const unaccounted = [];
for (const raw of leaves(BASE, "", [])) {
  if (raw.indexOf(" [") !== -1) continue;          /* sealed or wholesale */
  if (CHECKED_PATHS.indexOf(raw) !== -1) continue; /* checked individually */
  if (declared.indexOf(raw.split(".")[0]) !== -1) continue; /* tool says unsealed */
  unaccounted.push(raw);
}

if (declared.length === 0) {
  fail++; failures.push("could not read the tool's unsealed-field list");
  console.log("  WRONG     the tool printed no unsealed-field list to compare against");
} else if (unaccounted.length === 0) {
  pass++;
  console.log("  COMPLETE (correct)  every field is sealed, compared, checked, or declared unsealed");
  console.log("            the tool declared unsealed: " + declared.join(", "));
} else {
  fail++; failures.push("fields in no bucket: " + unaccounted.join(", "));
  console.log("  WRONG     these fields are neither sealed, checked, nor declared unsealed:");
  for (const u of unaccounted) console.log("              " + u);
  console.log("            classify each one, or have the tool declare it unsealed");
}

console.log("");
console.log("---------------------------------------------------------------------");
console.log(" THE REGISTRY LAYER");
console.log("---------------------------------------------------------------------");

const realFp = BASE.commerce_proof.signer.public_key_sha256;

function regFile(name, keys) {
  const f = path.join(TMP, name);
  fs.writeFileSync(f, JSON.stringify({
    schema: "SAFEGATE_SIGNING_KEY_REGISTRY_V1",
    published_at: "2026-01-01",
    keys: keys
  }, null, 2));
  return f;
}
const REG_OK = regFile("reg-correct.json",
  [{ key_id: KEY_ID, algorithm: "Ed25519", status: "active", public_key_sha256: realFp }]);
const REG_WRONG = regFile("reg-wrong.json",
  [{ key_id: KEY_ID, algorithm: "Ed25519", status: "active", public_key_sha256: "0".repeat(64) }]);
const REG_OTHER = regFile("reg-other.json",
  [{ key_id: "some-other-key", algorithm: "Ed25519", status: "active", public_key_sha256: realFp }]);

/* The registry can be a local file, so most of these cases need no
 * sockets at all. Keep it that way, for a dull reason worth stating:
 * spawnSync blocks the event loop, so a registry server listening inside
 * THIS process can never answer the child. Every request would time out
 * and these cases would quietly measure "unreachable" instead of the
 * logic they claim to measure, with one of them reporting a pass. A test
 * that cannot fail is worse than no test. So: local files for the
 * fingerprint logic, and one real socket in a separate process for the
 * network path. */
expectAccept("registry file publishes this exact key", ["--registry", REG_OK]);
expectReject2("registry file publishes a different fingerprint", ["--registry", REG_WRONG]);
expectReject2("registry file does not list this key_id", ["--registry", REG_OTHER]);
expectReject2("registry file does not exist", ["--registry", path.join(TMP, "nope.json")]);
expectAccept("file:// URL form of the registry", ["--registry", "file://" + REG_OK]);
expectAccept("--no-registry is a deliberate smaller question, still a pass",
  ["--no-registry"]);
expectAccept("--demo on an intact document, offline", ["--demo", "--no-registry"]);
expectAccept("--demo with a local registry file", ["--demo", "--registry", REG_OK]);

/* ------------------------------------------------------------------- */
const srvPath = path.join(TMP, "registry-server.js");
fs.writeFileSync(srvPath, [
  'const http=require("http"),fs=require("fs");',
  'const dir=process.argv[2];',
  'const s=http.createServer((q,r)=>{',
  '  const u=q.url.split("?")[0];',
  '  if(u.indexOf("/missing")===0){r.statusCode=404;return r.end("no");}',
  '  try{const b=fs.readFileSync(dir+"/reg-correct.json");',
  '    r.setHeader("content-type","application/json");r.end(b);}',
  '  catch(e){r.statusCode=500;r.end("err");}',
  '});',
  's.listen(0,"127.0.0.1",()=>console.log("PORT="+s.address().port));'
].join("\n"));

const srv = require("child_process").spawn(process.execPath, [srvPath, TMP],
  { stdio: ["ignore", "pipe", "inherit"] });

let started = false;
const bekle = setTimeout(() => {
  if (!started) {
    fail++; failures.push("registry server would not start");
    console.log("  COULD NOT START the local registry server");
    try { srv.kill(); } catch (e) {}
    bitir();
  }
}, 15000);

srv.stdout.on("data", d => {
  const m = /PORT=(\d+)/.exec(String(d));
  if (!m || started) return;
  started = true;
  clearTimeout(bekle);
  const base = "http://127.0.0.1:" + m[1];

  expectAccept("registry served over http", ["--registry", base + "/keys.json"]);
  expectReject2("registry unreachable in normal mode is NOT a full pass",
    ["--registry", base + "/missing"]);
  expectReject2("registry host that refuses connections is NOT a full pass",
    ["--registry", "http://127.0.0.1:1/keys.json"]);

  try { srv.kill(); } catch (e) {}
  bitir();
});

/* ---------------------------------------------------------------------
 * Which document is being verified.
 *
 * A saved response may be bare or nested under proof, yanit or response.
 * One wrapper is unwrapped. Anything ambiguous is refused rather than
 * resolved, and refused with exit 2, because an ambiguous file is a
 * problem with the input and not a verdict about a document.
 *
 * These scenarios exist because the earlier block chose silently. The
 * published sample at pay.safegatelabs.xyz/sample-verify-request.json is
 * wrapped as {"proof": ...}, so the accept cases are not hypothetical:
 * without them a stranger using SafeGate's own sample is told their
 * document is bad.
 * ------------------------------------------------------------------- */
function sarmal(ad, outer, beklenen) {
  const f = path.join(TMP, "wrap-" + Math.random().toString(36).slice(2) + ".json");
  fs.writeFileSync(f, JSON.stringify(outer, null, 2));
  const r = spawnSync(process.execPath, [VERIFY, f, "--no-registry"],
    { encoding: "utf8", timeout: 60000 });
  const ok = (r.status === beklenen);
  const etiket = beklenen === 0 ? "ACCEPTED" : (beklenen === 2 ? "EXIT 2  " : "REJECTED");
  if (ok) { pass++; console.log("  " + etiket + " (correct)  " + ad); }
  else {
    fail++; failures.push(ad);
    console.log("  EXIT " + r.status + "   (WRONG)    " + ad +
      "   expected " + beklenen);
  }
}

/* Mutates assurance everywhere it appears and re-signs, so the document
 * is genuinely signed rather than tampered: the point of these two cases
 * is the policy, not the signature. */
function seviyeli(level, commerceVerified, independentlyValidated) {
  const d = JSON.parse(JSON.stringify(BASE));
  const a = { level: level, commerce_verified: commerceVerified,
    independently_validated: independentlyValidated,
    limitation: "Synthetic document used to pin the current assurance policy." };
  d.assurance = JSON.parse(JSON.stringify(a));
  d.evidence_result.assurance = JSON.parse(JSON.stringify(a));
  d.commerce_proof.payload.assurance = JSON.parse(JSON.stringify(a));
  d.commerce_proof.payload.commerce_verified = commerceVerified;
  d.proof_verification.assurance_level = level;
  d.proof_verification.commerce_verified = commerceVerified;
  d.proof_verification.independently_validated = independentlyValidated;
  d.commerce_proof.payload.execution.response_hash =
    sha256(canonicalJson(d.evidence_result));
  d.commerce_proof.signing_statement.payload_sha256 =
    sha256(canonicalJson(d.commerce_proof.payload));
  d.commerce_proof.signature_base64 = crypto.sign(null,
    Buffer.from(canonicalJson(d.commerce_proof.signing_statement), "utf8"),
    keyPair.privateKey).toString("base64");
  return d;
}

function sarmalTestleri() {
  console.log("");
  console.log("---------------------------------------------------------------------");
  console.log(" WHICH DOCUMENT  (wrappers, and refusing to guess)");
  console.log("---------------------------------------------------------------------");

  const OTEKI = JSON.parse(JSON.stringify(BASE));
  OTEKI.request_id = "SG-A-DIFFERENT-DOCUMENT";
  OTEKI.evidence_result.request_id = "SG-A-DIFFERENT-DOCUMENT";
  OTEKI.commerce_proof.payload.execution.response_hash =
    sha256(canonicalJson(OTEKI.evidence_result));
  OTEKI.commerce_proof.signing_statement.payload_sha256 =
    sha256(canonicalJson(OTEKI.commerce_proof.payload));
  OTEKI.commerce_proof.signature_base64 = crypto.sign(null,
    Buffer.from(canonicalJson(OTEKI.commerce_proof.signing_statement), "utf8"),
    keyPair.privateKey).toString("base64");

  sarmal("the document on its own, no wrapper", BASE, 0);
  sarmal("nested under proof, the shape of the published sample",
    { proof: BASE }, 0);
  sarmal("nested under yanit", { yanit: BASE }, 0);
  sarmal("nested under response", { response: BASE }, 0);

  sarmal("two different documents in one file, proof and response",
    { proof: BASE, response: OTEKI }, 2);
  sarmal("the same document under two wrappers is still ambiguous",
    { proof: BASE, yanit: BASE }, 2);
  sarmal("a document of its own plus a proof wrapper",
    Object.assign(JSON.parse(JSON.stringify(BASE)), { proof: OTEKI }), 2);
  sarmal("a proof wrapper with nothing verifiable inside",
    { proof: {} }, 2);
  sarmal("a proof wrapper that is not an object at all",
    { proof: "this is not a document" }, 2);
  sarmal("a proof wrapper set to null", { proof: null }, 2);
  sarmal("an empty wrapper next to a usable one is still ambiguous",
    { proof: BASE, response: {} }, 2);

  console.log("");
  console.log("---------------------------------------------------------------------");
  console.log(" ASSURANCE POLICY AS PUBLISHED TODAY");
  console.log("---------------------------------------------------------------------");
  console.log("  pay.safegatelabs.xyz/api/health publishes assurance_ceiling OBSERVED");
  console.log("  and skill.md states commerce_verified is always false.");
  console.log("  These two cases pin that policy so it cannot be loosened by accident.");

  sarmal("a genuinely signed VALIDATED document is not a full pass",
    seviyeli("VALIDATED", false, true), 1);
  sarmal("a genuinely signed THIRD_PARTY_ATTESTED document claiming " +
    "commerce_verified is not a full pass",
    seviyeli("THIRD_PARTY_ATTESTED", true, true), 1);
}

function bitir() {
  sarmalTestleri();

  console.log("");
  console.log("---------------------------------------------------------------------");
  console.log(" MALFORMED INPUT");
  console.log("---------------------------------------------------------------------");
  const bad = path.join(TMP, "not-json.json");
  fs.writeFileSync(bad, "{ this is not json");
  let r = spawnSync(process.execPath, [VERIFY, bad, "--no-registry"], { encoding: "utf8" });
  if (r.status === 2) { pass++; console.log("  EXIT 2   (correct)  a file that is not JSON"); }
  else { fail++; failures.push("not JSON"); console.log("  EXIT " + r.status + "   (WRONG)    a file that is not JSON"); }

  r = spawnSync(process.execPath, [VERIFY, path.join(TMP, "no-such-file.json"), "--no-registry"], { encoding: "utf8" });
  if (r.status === 2) { pass++; console.log("  EXIT 2   (correct)  a file that does not exist"); }
  else { fail++; failures.push("missing file"); console.log("  EXIT " + r.status + "   (WRONG)    a file that does not exist"); }

  fs.writeFileSync(path.join(TMP, "empty-object.json"), "{}");
  r = spawnSync(process.execPath, [VERIFY, path.join(TMP, "empty-object.json"), "--no-registry"], { encoding: "utf8" });
  if (r.status !== 0) { pass++; console.log("  REJECTED (correct)  an empty JSON object"); }
  else { fail++; failures.push("empty object"); console.log("  ACCEPTED (WRONG)    an empty JSON object"); }

  r = spawnSync(process.execPath, [VERIFY], { encoding: "utf8" });
  if (r.status === 2) { pass++; console.log("  EXIT 2   (correct)  no document argument at all"); }
  else { fail++; failures.push("no argument"); console.log("  EXIT " + r.status + "   (WRONG)    no document argument at all"); }

  console.log("");
  console.log("=====================================================================");
  console.log(" RESULT");
  console.log("=====================================================================");
  console.log("");
  console.log("  " + pass + " correct, " + fail + " wrong");
  if (fail > 0) {
    console.log("");
    console.log("  These cases did not behave as they must:");
    for (const f of failures) console.log("    - " + f);
    console.log("");
    console.log("  Do not publish or rely on this build.");
    process.exitCode = 1;
  } else {
    console.log("");
    console.log("  Every case behaved as it must.");
    process.exitCode = 0;
  }
  /* fs.rmSync arrived in Node 14.14. On anything older this used to throw
   * into the empty catch below, which left the temp directory behind in
   * silence. The README says Node 14 works, so make that true rather
   * than nearly true. */
  try {
    if (typeof fs.rmSync === "function") fs.rmSync(TMP, { recursive: true, force: true });
    else fs.rmdirSync(TMP, { recursive: true });
  } catch (e) {}
}
