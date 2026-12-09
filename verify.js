#!/usr/bin/env node
"use strict";
/* =====================================================================
 * SafeGate CommerceProof - independent verifier
 *
 * WHAT THIS IS
 *   A single file, no dependencies, that checks a SafeGate signed
 *   commerce evidence document without trusting SafeGate.
 *
 * WHAT IT PROVES
 *   That the document has not been altered since it was signed, and
 *   that the key which signed it is the key SafeGate publishes in a
 *   registry you fetch yourself, separately from the document.
 *
 * WHAT IT DOES NOT PROVE
 *   Who holds that key. A key is published by its owner. This makes
 *   the signature independent of the proof; it does not make it
 *   independent of SafeGate.
 *   It also does not prove that a merchant delivered anything.
 *   SafeGate says so itself, in the document: assurance is OBSERVED,
 *   commerce_verified is false, independently_validated is false.
 *
 * USAGE
 *   node verify.js <document.json>
 *   node verify.js <document.json> --no-registry   (offline checks only)
 *   node verify.js <document.json> --registry <url-or-local-file>
 *   node verify.js --demo <document.json>          (show tampering fail)
 *
 * EXIT CODES
 *   0  every check passed
 *   1  a check failed, OR the registry step could not be completed
 *   2  the document could not be read at all
 *
 * An unreachable registry is deliberately NOT a pass. Use --no-registry
 * if you mean to ask the smaller, offline-only question.
 *
 * The negative regression tests live next to this file in
 * test-negative.js. Run them. A verifier you have not watched reject
 * things is a decoration.
 * ===================================================================== */

const fs = require("fs");
const crypto = require("crypto");

const DEFAULT_REGISTRY_URL = "https://pay.safegatelabs.xyz/.well-known/safegate-keys.json";
/* --registry <url> lets you pin a different copy, or a local one.
 * The point of this step is that YOU choose where the key comes from. */
function registryUrl(args) {
  const i = args.indexOf("--registry");
  return (i !== -1 && args[i + 1] && args[i + 1].indexOf("--") !== 0) ? args[i + 1] : DEFAULT_REGISTRY_URL;
}

/* ---------------------------------------------------------------------
 * Canonical JSON.
 *
 * The signature is computed over this exact serialisation, so it is
 * reproduced here byte for byte. Object keys sorted, no whitespace,
 * scalars via JSON.stringify. If this differed by one character the
 * signature would never verify, which is the point: you do not have to
 * take our word for the format either, you can read it right here.
 * ------------------------------------------------------------------- */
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

/* ------------------------------------------------------------------- */
let gecen = 0, dusen = 0;
const satirlar = [];
function check(name, ok, detail) {
  if (ok) { gecen++; satirlar.push("  PASS  " + name); }
  else { dusen++; satirlar.push("  FAIL  " + name + (detail ? "\n        " + detail : "")); }
  return ok;
}
function note(s) { satirlar.push("        " + s); }

/* ---------------------------------------------------------------------
 * The document contract.
 *
 * Every path listed here MUST be present, and absence is a failure
 * rather than a reason to skip a check.
 *
 * That is the whole point of having this list. A verifier written as "if
 * the field is there, compare it" can be disarmed by deletion: remove
 * the copy a value is checked against, and the check for that value does
 * not fail, it stops existing, and the document goes through with fewer
 * passes and the same banner at the bottom. The convenience copies at
 * the top of the document are the ones worth attacking, because they are
 * the ones a human reads.
 *
 * A check you can delete is not a check. So if a document arrives
 * without one of these fields, this tool names the field and rejects the
 * document. That is the right outcome whichever explanation is true:
 * either the document was altered, or the issuer broke its own contract
 * and should hear about it.
 * ------------------------------------------------------------------- */
const MANDATORY = [
  "schema",
  "request_id",
  "commerce_proof.signer.key_id",
  "commerce_proof.signer.public_key_pem",
  "commerce_proof.signer.public_key_sha256",
  "commerce_proof.schema",
  "commerce_proof.version",
  "commerce_proof.signer.scheme",
  "commerce_proof.signer.trust",
  "commerce_proof.signature_base64",
  "commerce_proof.signing_statement.algorithm",
  "commerce_proof.signing_statement.payload_sha256",
  "commerce_proof.signing_statement.proof_id",
  "commerce_proof.signing_statement.key_id",
  "commerce_proof.payload.proof_id",
  "commerce_proof.payload.execution.response_hash",
  "evidence_result",
  "evidence_result.request_id",
  "evidence_result.safegate_fee",
  "evidence_result.commerce_payment",
  "evidence_result.assurance",
  "safegate_fee",
  "commerce_payment",
  "assurance.level",
  "assurance.commerce_verified",
  "assurance.independently_validated",
  "assurance.limitation",
  "proof_verification.proof_id",
  "proof_verification.assurance_level",
  "proof_verification.commerce_verified",
  "proof_verification.independently_validated",
  "proof_verification.signer_key_id",
  "proof_verification.signer_fingerprint_sha256",
  "proof_verification.ok",
  "proof_verification.signature_status",
  "proof_verification.signer_trust",
  "third_party_evidence",
  "evidence_result.third_party_evidence"
];

/* Top-level keys this tool ties to something the signature or the hash
 * chain covers, or settles by cross-check against what it measured
 * itself. Anything outside this set can be edited without breaking a
 * single check, so the tool names it rather than letting a reader assume
 * the seal covers the whole file.
 *
 * evidence_request is deliberately NOT in here. Real documents carry it
 * without a request_id inside, so there is nothing in the sealed data to
 * compare it against. Claiming otherwise would be the same overclaim
 * this tool exists to avoid. */
const BOUND_TOP_LEVEL = [
  "schema", "request_id", "commerce_proof", "evidence_result",
  "safegate_fee", "commerce_payment", "assurance", "proof_verification",
  "third_party_evidence"
];

/* Why a particular field is unsealed, where the reason is not obvious.
 * Printed next to the field, because a bare list invites the reader to
 * assume the omission was an oversight rather than a fact. */
const UNSEALED_REASONS = {
  evidence_request: "no request_id inside it, so nothing sealed to compare it to",
  ok: "HTTP-shaped framing",
  status: "HTTP-shaped framing",
  capability: "HTTP-shaped framing",
  payment_context: "HTTP-shaped framing"
};

function getPath(obj, dotted) {
  let v = obj;
  for (const k of dotted.split(".")) {
    if (v === null || typeof v !== "object" || !(k in v)) return undefined;
    v = v[k];
  }
  return v;
}

/* ------------------------------------------------------------------- */
function verifyDocument(doc) {
  gecen = 0; dusen = 0; satirlar.length = 0;

  /* --- shape ------------------------------------------------------- */
  const okShape = check("document is a SafeGate signed commerce evidence",
    doc && doc.schema === "SAFEGATE_X402_SIGNED_COMMERCE_EVIDENCE_V1" &&
    doc.commerce_proof && doc.commerce_proof.signer && doc.commerce_proof.payload &&
    doc.commerce_proof.signing_statement && doc.commerce_proof.signature_base64,
    "expected schema SAFEGATE_X402_SIGNED_COMMERCE_EVIDENCE_V1 with a commerce_proof");
  if (!okShape) {
    /* A document that declares some other schema is not a forgery, it is
     * the wrong input. Say so plainly, because "FAIL" on its own invites
     * the reader to conclude something false about a document this tool
     * was never meant to read. */
    if (doc && typeof doc.schema === "string" &&
        doc.schema !== "SAFEGATE_X402_SIGNED_COMMERCE_EVIDENCE_V1") {
      note("this document declares schema " + doc.schema);
      note("this tool covers signed commerce evidence only. Other SafeGate");
      note("responses have their own formats and their own contracts, so this");
      note("result says nothing about whether that document is sound.");
    }
    return { gecen, dusen, satirlar, fingerprint: null };
  }

  /* --- the contract, before anything is compared ------------------- */
  const missing = MANDATORY.filter(pp => getPath(doc, pp) === undefined);
  check("every field of the document contract is present", missing.length === 0,
    missing.length + " mandatory field(s) missing");
  if (missing.length) {
    for (const m of missing) note("missing: " + m);
    note("a document missing any of these cannot be checked, so it is rejected");
    return { gecen, dusen, satirlar, fingerprint: null };
  }

  const cp = doc.commerce_proof;
  const st = cp.signing_statement;

  /* The outer labels on commerce_proof sit outside the signature and
   * outside the hash chain, so they are claims like any other. They are
   * pinned to the contract this verifier knows. A version bump SHOULD
   * stop a verifier that was written against the old contract: that is
   * what a version is for, and silence would be the wrong answer. */
  check("commerce_proof declares the schema this verifier knows",
    cp.schema === "SAFEGATE_SIGNED_AGENT_COMMERCE_PROOF_V1",
    "found " + JSON.stringify(cp.schema));
  check("commerce_proof declares the version this verifier knows",
    cp.version === "1.0.0",
    "found " + JSON.stringify(cp.version) +
    "; a different version may use a contract this verifier does not know");

  /* --- 1. the signature itself ------------------------------------- */
  let pub = null, fingerprint = null;
  try {
    pub = crypto.createPublicKey(cp.signer.public_key_pem);
  } catch (e) {
    check("public key in the document parses", false, String(e.message).slice(0, 120));
    return { gecen, dusen, satirlar, fingerprint: null };
  }
  check("public key in the document parses", true);
  check("key algorithm is Ed25519",
    pub.asymmetricKeyType === "ed25519" && st.algorithm === "Ed25519",
    "found " + pub.asymmetricKeyType + " / " + st.algorithm);
  /* signer.scheme is a claim with nothing in the sealed data to compare
   * it against, but the tool can read the real key type, so the claim is
   * checked against that rather than taken on faith. */
  check("signer.scheme agrees with the key this tool actually parsed",
    cp.signer.scheme === "Ed25519",
    "document says " + JSON.stringify(cp.signer.scheme) +
    ", key parses as " + pub.asymmetricKeyType);
  /* signer.trust is pinned for the same reason assurance.level is pinned
   * below: it is the field a forger would raise to imply an audit that
   * nobody performed. The only honest value for a self-published key is
   * the one SafeGate publishes. */
  check("signer.trust claims no more than cryptographic integrity",
    cp.signer.trust === "CRYPTOGRAPHIC_INTEGRITY_ONLY",
    "found " + JSON.stringify(cp.signer.trust));

  let sigOk = false;
  try {
    sigOk = crypto.verify(null,
      Buffer.from(canonicalJson(st), "utf8"),
      pub,
      Buffer.from(cp.signature_base64, "base64"));
  } catch (e) { /* stays false */ }
  check("Ed25519 signature is valid over canonicalJson(signing_statement)", sigOk,
    "if this fails, the document was altered after signing");

  /* --- 2. the key's fingerprint ------------------------------------ */
  fingerprint = sha256(pub.export({ type: "spki", format: "der" }));
  check("signer.public_key_sha256 equals sha256 of the key's SPKI bytes",
    fingerprint === cp.signer.public_key_sha256,
    "computed " + fingerprint);

  /* --- 3. what the signature actually covers ----------------------- */
  /* The signed statement is small. It commits to the payload by hash,
   * and the payload commits to the result document by hash. Follow the
   * chain and nothing can be swapped underneath it. */
  check("signing_statement.payload_sha256 equals sha256(canonicalJson(payload))",
    st.payload_sha256 === sha256(canonicalJson(cp.payload)),
    "computed " + sha256(canonicalJson(cp.payload)));
  check("signing_statement.proof_id equals payload.proof_id",
    st.proof_id === cp.payload.proof_id);
  check("signing_statement.key_id equals signer.key_id",
    st.key_id === cp.signer.key_id);
  check("payload.execution.response_hash equals sha256(canonicalJson(evidence_result))",
    cp.payload.execution.response_hash === sha256(canonicalJson(doc.evidence_result)),
    "computed " + sha256(canonicalJson(doc.evidence_result)));
  note("this is how the fee is bound: the fee is not a field inside the signed");
  note("payload, but it lives in evidence_result, whose hash IS inside it.");

  /* --- 4. the convenience copies agree with the bound originals ----- */
  /* These are where a forger would work, because these are the ones a
   * human reads. Unconditional now, by design. */
  for (const k of ["safegate_fee", "commerce_payment", "assurance"]) {
    check("top-level " + k + " is identical to the hash-bound copy",
      canonicalJson(doc[k]) === canonicalJson(doc.evidence_result[k]));
  }
  check("top-level request_id matches the hash-bound request_id",
    doc.request_id === doc.evidence_result.request_id);
  check("top-level third_party_evidence is identical to the hash-bound copy",
    canonicalJson(doc.third_party_evidence) ===
    canonicalJson(doc.evidence_result.third_party_evidence));

  /* --- 5. the summary block agrees with the bound originals --------- */
  /* proof_verification is SafeGate's own summary of the result. It is
   * not covered by the signature, so every field of it that has a bound
   * counterpart is compared against that counterpart. */
  const pv = doc.proof_verification;
  check("proof_verification reports the same key fingerprint",
    pv.signer_fingerprint_sha256 === fingerprint);
  check("proof_verification reports the same key_id",
    pv.signer_key_id === cp.signer.key_id);
  check("proof_verification reports the same proof_id",
    pv.proof_id === cp.payload.proof_id);
  check("proof_verification repeats the bound assurance level",
    pv.assurance_level === doc.evidence_result.assurance.level);
  check("proof_verification repeats the bound commerce_verified",
    pv.commerce_verified === doc.evidence_result.assurance.commerce_verified);
  check("proof_verification repeats the bound independently_validated",
    pv.independently_validated === doc.evidence_result.assurance.independently_validated);
  /* ok and signature_status have no bound counterpart, but they are
   * claims about something this tool measured for itself, so they are
   * checked against that measurement. Both directions matter: a
   * document must not report a failure this tool did not find, and it
   * must certainly not claim VERIFIED when the signature did not verify. */
  check("proof_verification.signer_trust repeats signer.trust",
    pv.signer_trust === cp.signer.trust,
    "summary says " + JSON.stringify(pv.signer_trust) +
    ", signer says " + JSON.stringify(cp.signer.trust));
  check("proof_verification agrees with the signature result measured here",
    sigOk ? (pv.ok === true && pv.signature_status === "VERIFIED")
          : (pv.ok !== true && pv.signature_status !== "VERIFIED"),
    sigOk ? "the signature verified here, so the document must not say otherwise"
          : "the signature did NOT verify here, so the document must not claim VERIFIED");

  /* --- 6. the limits, read back out loud ---------------------------- */
  const a = doc.assurance;
  check("assurance level is OBSERVED, as published", a.level === "OBSERVED", "found " + a.level);
  check("commerce_verified is false, as published", a.commerce_verified === false);
  check("independently_validated is false, as published", a.independently_validated === false);
  check("the document states its own limitation in words",
    typeof a.limitation === "string" && a.limitation.length > 40);

  /* --- 7. say what is NOT sealed ------------------------------------ */
  const unbound = Object.keys(doc).filter(k => BOUND_TOP_LEVEL.indexOf(k) === -1);
  if (unbound.length) {
    satirlar.push("  NOTE  no seal covers these fields, and nothing above checks them:");
    for (const k of unbound)
      note(k + (UNSEALED_REASONS[k] ? "  -  " + UNSEALED_REASONS[k] : ""));
    note("any of these can be edited without breaking a single check above,");
    note("so read them as the server's framing, not as sealed evidence");
  }

  return { gecen, dusen, satirlar, fingerprint };
}

/* ---------------------------------------------------------------------
 * A plain https GET.
 *
 * Deliberately not the global fetch(). fetch keeps its connection pool
 * alive after the response is read, and on Windows that pool plus an
 * explicit process exit makes Node abort with a libuv assertion after
 * the verdict has already printed. A crash banner under a PASS is the
 * last thing a verification tool should show, and the exit code would
 * be wrong, which breaks the one promise CI cares about.
 *
 * node:https also means this file runs on older Node, and the request
 * is simple enough to read in full: one GET, no redirects followed, a
 * timeout, and a cap on how many bytes we will take.
 * ------------------------------------------------------------------- */
/* The registry does not have to come over the network. Hand this tool a
 * local path or a file:// URL and it reads that instead, which is what
 * air-gapped checking looks like: fetch the registry once on a machine
 * that has network, carry the file over, verify with no network at all.
 * It is still an independent source, which is the only thing that matters. */
function readRegistry(loc) {
  if (/^https?:\/\//i.test(loc)) return getJson(loc);
  const p = /^file:\/\//i.test(loc) ? require("url").fileURLToPath(loc) : loc;
  return Promise.resolve({ status: 200, body: fs.readFileSync(p, "utf8") });
}

function getJson(url) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === "http:" ? require("http") : require("https");
    const req = lib.get({
      protocol: u.protocol,
      hostname: u.hostname,
      port: u.port || (u.protocol === "http:" ? 80 : 443),
      path: u.pathname + u.search,
      agent: false,                /* no pooling, socket dies with the request */
      headers: { "accept": "application/json", "connection": "close" }
    }, res => {
      /* A redirect is not followed on purpose: the registry location is
       * part of what you are checking. If it moves, you should know. */
      if (res.statusCode >= 300 && res.statusCode < 400) {
        res.resume();
        return reject(new Error("registry redirected (" + res.statusCode + "), not following"));
      }
      let body = "";
      let bytes = 0;
      res.setEncoding("utf8");
      res.on("data", d => {
        bytes += d.length;
        if (bytes > 1048576) { req.destroy(new Error("registry response too large")); return; }
        body += d;
      });
      res.on("end", () => resolve({ status: res.statusCode, body: body }));
    });
    req.setTimeout(15000, () => req.destroy(new Error("registry timed out after 15s")));
    req.on("error", reject);
  });
}

/* ---------------------------------------------------------------------
 * The registry step. This is the one that matters most.
 *
 * Everything above proves the document is internally consistent and
 * signed by WHATEVER key is printed inside it. That alone is not much:
 * anyone can sign anything with a key they made up and print it next to
 * the signature. So fetch the key from somewhere the document does not
 * control, and compare.
 * ------------------------------------------------------------------- */
async function checkRegistry(fingerprint, keyId, REGISTRY_URL) {
  const out = [];
  let ok = false;
  try {
    const r = await readRegistry(REGISTRY_URL);
    if (r.status !== 200) { out.push("  WARN  registry responded " + r.status); return { ok: false, out, reachable: false }; }
    const reg = JSON.parse(r.body);
    const entry = (reg.keys || []).find(k => k.key_id === keyId);
    if (!entry) {
      out.push("  FAIL  key_id " + keyId + " is NOT listed in the published registry");
      return { ok: false, out, reachable: true };
    }
    ok = entry.public_key_sha256 === fingerprint;
    out.push((ok ? "  PASS  " : "  FAIL  ") +
      "the key that signed this document is the key SafeGate publishes");
    out.push("        registry : " + REGISTRY_URL);
    out.push("        key_id   : " + entry.key_id + "   status: " + entry.status);
    out.push("        published: " + reg.published_at + "   schema: " + reg.schema);
    if (!ok) {
      out.push("        registry fingerprint : " + entry.public_key_sha256);
      out.push("        document fingerprint : " + fingerprint);
    }
    return { ok, out, reachable: true };
  } catch (e) {
    out.push("  WARN  could not reach the registry: " + String(e.message).slice(0, 90));
    out.push("        offline checks above still hold; run again with network to complete this one");
    return { ok: false, out, reachable: false };
  }
}

/* ------------------------------------------------------------------- */
function tamperDemo(doc) {
  /* Change one character in a value the signature covers, and watch the
   * whole thing fall over. Nothing subtle, nothing hidden. */
  const copy = JSON.parse(JSON.stringify(doc));
  const before = copy.commerce_proof.payload.payment.amount_base_units;
  copy.commerce_proof.payload.payment.amount_base_units = String(before) + "0";
  console.log("");
  console.log("=====================================================================");
  console.log(" TAMPER DEMONSTRATION");
  console.log("=====================================================================");
  console.log("");
  console.log("  Changing commerce_proof.payload.payment.amount_base_units");
  console.log("    from " + before + " to " + copy.commerce_proof.payload.payment.amount_base_units);
  console.log("  Nothing else is touched. The signature is left exactly as it was.");
  console.log("");
  const r = verifyDocument(copy);
  for (const l of r.satirlar) console.log(l);
  console.log("");
  console.log("  Result: " + r.gecen + " passed, " + r.dusen + " failed.");
  console.log("  A single digit is enough. That is the whole idea.");
  console.log("");
  /* The demo checks itself. If a tampered document came out clean, this
   * build is broken or has been got at, and that is worth a loud line and
   * a non-zero exit rather than a cheerful banner. */
  if (r.dusen > 0) {
    console.log("  The tampered document was rejected, as it must be.");
    return true;
  }
  console.log("  ALARM: the tampered document PASSED every check.");
  console.log("  Do not trust this copy of verify.js. Fetch it again from source.");
  console.log("");
  return false;
}

/* ------------------------------------------------------------------- */
async function main() {
  const args = process.argv.slice(2);
  const demo = args.includes("--demo");
  const noRegistry = args.includes("--no-registry");
  /* --registry takes a value, so that one argument is not the file.
   * Note the guard: indexOf returns -1 when absent, and -1 + 1 is 0,
   * which would have silently swallowed the first argument. */
  const ri = args.indexOf("--registry");
  const atla = ri === -1 ? -1 : ri + 1;
  const file = args.find((a, i) => a.indexOf("--") !== 0 && i !== atla);

  if (!file) {
    console.log("");
    console.log("SafeGate CommerceProof - independent verifier");
    console.log("");
    console.log("  node verify.js <document.json>");
    console.log("  node verify.js <document.json> --no-registry");
    console.log("  node verify.js <document.json> --demo");
    console.log("  node verify.js <document.json> --registry <url-or-local-file>");
    console.log("");
    process.exitCode = 2;
    return;
  }
  let doc;
  try { doc = JSON.parse(fs.readFileSync(file, "utf8")); }
  catch (e) { console.error("Could not read " + file + ": " + e.message); process.exitCode = 2; return; }

  /* -------------------------------------------------------------------
   * One document, chosen without guessing.
   *
   * A SafeGate response may arrive bare or wrapped by whatever saved it,
   * and both shapes are published:
   *
   *   pay.safegatelabs.xyz/sample-commerceproof.json    bare
   *   pay.safegatelabs.xyz/sample-verify-request.json   {"proof": ...}
   *
   * The earlier version of this block took the first wrapper that
   * happened to contain a commerce_proof and carried on. Two things were
   * wrong with that. A file holding two different documents had one of
   * them silently ignored, so the verdict referred to a document the
   * reader had no way to identify from the output. And a wrapper with no
   * commerce_proof inside was stepped over as if it were not there,
   * which let the tool check something other than what the file is
   * about. Both are the same mistake: choosing on the reader's behalf
   * and not saying so.
   *
   * The paid gate behind this tool refuses ambiguous input on purpose:
   * it takes exactly one of proof or payment and answers 400
   * AMBIGUOUS_INPUT otherwise. A verifier has no business being looser
   * about its own input than the service it verifies. So: exactly one
   * candidate, or nothing is verified and the exit code says the input
   * was the problem.
   *
   * Note the deliberate consequence: a document that carries a
   * commerce_proof of its own AND a wrapper key is refused rather than
   * resolved. No published SafeGate document does that, and measurement
   * says so rather than assumption. The bare sample's fourteen
   * top-level keys contain none of these names, and the wrapped
   * sample's inner document contains none of them either.
   * ----------------------------------------------------------------- */
  const WRAPPER_KEYS = ["proof", "yanit", "response"];
  const candidates = [];
  if (doc && typeof doc === "object" && !Array.isArray(doc)) {
    if (Object.prototype.hasOwnProperty.call(doc, "commerce_proof"))
      candidates.push({ where: "the document itself", doc: doc, usable: true });
    for (const k of WRAPPER_KEYS) {
      if (!Object.prototype.hasOwnProperty.call(doc, k)) continue;
      const v = doc[k];
      const isObject = v !== null && typeof v === "object" && !Array.isArray(v);
      candidates.push({
        where: "the \"" + k + "\" wrapper",
        doc: isObject ? v : null,
        usable: isObject && Object.prototype.hasOwnProperty.call(v, "commerce_proof")
      });
    }
  }

  if (candidates.length > 1) {
    console.error("");
    console.error("This file carries more than one document candidate:");
    for (const c of candidates)
      console.error("  " + c.where + (c.usable ? "" : "   (nothing verifiable inside it)"));
    console.error("");
    console.error("Separate them and run again, naming the one you mean. This tool");
    console.error("will not choose for you: whichever it picked, the verdict would");
    console.error("refer to a document you did not name, and nothing in the output");
    console.error("would tell you which one it was.");
    console.error("");
    process.exitCode = 2;
    return;
  }

  if (candidates.length === 1 && candidates[0].where !== "the document itself") {
    if (!candidates[0].usable) {
      console.error("");
      console.error("This file has " + candidates[0].where + ", but there is no");
      console.error("commerce_proof inside it, so there is nothing here to verify.");
      console.error("Nothing else in the file is checked instead, on purpose: the");
      console.error("wrapper says what the file is meant to contain.");
      console.error("");
      process.exitCode = 2;
      return;
    }
    doc = candidates[0].doc;
  }

  console.log("");
  console.log("=====================================================================");
  console.log(" SafeGate CommerceProof - independent verification");
  console.log("=====================================================================");
  console.log("");
  console.log("  file : " + file);
  if (doc && doc.request_id) console.log("  request_id : " + doc.request_id);
  if (doc && doc.commerce_proof && doc.commerce_proof.payload)
    console.log("  proof_id   : " + doc.commerce_proof.payload.proof_id);
  console.log("");
  console.log("---------------------------------------------------------------------");
  console.log(" OFFLINE CHECKS  (no network, nothing trusted but mathematics)");
  console.log("---------------------------------------------------------------------");

  const r = verifyDocument(doc);
  for (const l of r.satirlar) console.log(l);

  let regOk = null;
  if (!noRegistry && r.fingerprint) {
    console.log("");
    console.log("---------------------------------------------------------------------");
    console.log(" REGISTRY CHECK  (the key, fetched from outside the document)");
    console.log("---------------------------------------------------------------------");
    const reg = await checkRegistry(r.fingerprint, doc.commerce_proof.signer.key_id, registryUrl(args));
    for (const l of reg.out) console.log(l);
    regOk = reg.reachable ? reg.ok : null;   /* null means: could not check */
  }

  console.log("");
  console.log("=====================================================================");
  console.log(" VERDICT");
  console.log("=====================================================================");
  console.log("");
  const offlineOk = r.dusen === 0;
  if (offlineOk && noRegistry) {
    console.log("  VERIFIED (offline only)");
    console.log("");
    console.log("  Every field the signature and the hash chain cover is exactly as");
    console.log("  it was signed. You asked for the offline checks only, so where the");
    console.log("  key comes from was not checked. That is a smaller question than");
    console.log("  the one a full run answers, and it was answered.");
  } else if (offlineOk && regOk === true) {
    console.log("  VERIFIED");
    console.log("");
    console.log("  Every field the signature and the hash chain cover is exactly as");
    console.log("  it was signed, and the key that signed it is the key SafeGate");
    console.log("  publishes in a registry you fetched yourself, not the one printed");
    console.log("  inside the document.");
  } else if (offlineOk && regOk === null) {
    console.log("  INCOMPLETE");
    console.log("");
    console.log("  The offline checks passed, but the registry could not be reached,");
    console.log("  so the key's provenance was NOT checked. A forger who generates");
    console.log("  their own key produces a document that passes every offline check,");
    console.log("  and the registry is the step that catches it. Until that step runs");
    console.log("  this is not a pass, so the exit code is 1.");
    console.log("");
    console.log("  Run again with network access, point --registry at a local copy of");
    console.log("  the registry file, or say --no-registry if you meant to ask the");
    console.log("  smaller question on purpose.");
  } else if (offlineOk && regOk === false) {
    console.log("  FAILED");
    console.log("");
    console.log("  The document is internally consistent, but the key that signed it");
    console.log("  is NOT the key SafeGate publishes. Do not rely on this document.");
  } else {
    console.log("  FAILED");
    console.log("");
    console.log("  " + r.dusen + " check(s) failed. The document is not what it claims to be.");
  }

  console.log("");
  console.log("---------------------------------------------------------------------");
  console.log(" WHAT THIS VERDICT DOES NOT MEAN");
  console.log("---------------------------------------------------------------------");
  console.log("  It does not establish who holds the signing key. A key is published");
  console.log("  by its owner. This makes the signature independent of the proof; it");
  console.log("  does not make it independent of SafeGate.");
  console.log("");
  console.log("  It does not mean a merchant delivered anything. SafeGate's own");
  console.log("  document says so: assurance OBSERVED, commerce_verified false,");
  console.log("  independently_validated false.");
  console.log("");
  console.log("  The genuinely independent layers are the chain itself and any");
  console.log("  third-party screening, not this signature.");
  console.log("");

  const demoOk = (demo && offlineOk) ? tamperDemo(doc) : true;

  /* process.exitCode, not process.exit(): we let Node finish on its own.
   * An abrupt exit while a socket is still closing is what produced a
   * libuv abort on Windows, printed after the verdict. Setting the code
   * and returning gives the same exit status with nothing left dangling. */
  /* A registry that could not be reached is not a pass. Silently
   * degrading to a weaker check while still reporting success is how a
   * verifier becomes decoration in someone's pipeline. --no-registry is
   * the way to ask the smaller question, and it is honest because the
   * person running it chose it. */
  const registryStepOk = noRegistry ? true : (regOk === true);
  process.exitCode = (offlineOk && registryStepOk && demoOk) ? 0 : 1;
}

main().catch(e => { console.error(e); process.exitCode = 1; });
