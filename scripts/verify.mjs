// Verifies the published chain: sequence continuity, prev linkage, scheme, every signature, and - for
// records published under v2 - the third-party timestamp that makes the publication time independent.
//
// Two schemes are valid, and the scheme field decides which canonical text is signed:
//   v1  five fields   - seq, interval_start_utc, prev, commitment, scheme
//   v2  six fields    - the five above plus published_at
// A v1 record cannot carry a signed publication time, because nothing in v1 signs one. A v1 record that
// has a published_at field is therefore reported: the field is present and NOT covered by the signature.
//
// FAIL-CLOSED RULE (SCHEMA.md, "the rule that makes this a control"): a v2 record without a valid token
// is an ERROR, not a warning. A record whose token does not cover its bytes, or does not chain to the
// pinned TSA certificate, is an error under either scheme. Timeliness is separate from validity: a token
// proves the bytes existed at genTime, and whether genTime sits inside the interval's window is a
// compliance judgement reported per record and enforced only with --require-timely. Collapsing those two
// is how a late record gets called a valid one.
import { createPublicKey, verify } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { verifyToken } from "./timestamp.mjs";

const V1 = "exora-cp-v1:sha256-merkle+ed25519";
const V2 = "exora-cp-v2:sha256-merkle+ed25519";
const KNOWN = new Set([V1, V2]);
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const STEP_MS = 15 * 60 * 1000;

const args = process.argv.slice(2);
const flag = (name, fallback) => {
  const i = args.indexOf(name);
  return i === -1 ? fallback : args[i + 1];
};
const GRACE_MS = Number(flag("--grace-seconds", "300")) * 1000;
const REQUIRE_TIMELY = args.includes("--require-timely");

const pub = createPublicKey({ key: JSON.parse(readFileSync("keys/signing-key.pub.jwk.json", "utf8")), format: "jwk" });
const files = readdirSync("checkpoints").filter((f) => f.endsWith(".json")).sort();
if (files.length === 0) { console.error("no checkpoints"); process.exit(2); }

const canonical = (r) => {
  const base =
    `seq=${r.seq}\ninterval_start_utc=${r.interval_start_utc}\nprev=${r.prev}\ncommitment=${r.commitment}\nscheme=${r.scheme}\n`;
  return r.scheme === V2 ? `${base}published_at=${r.published_at}\n` : base;
};

const nowMs = Date.now();
let expectedSeq = null, prev = null, errors = 0, v1 = 0, v2 = 0;
const unsignedTimes = [];
const tokenStats = { verified: 0, missing: 0, late: 0, early: 0, invalid: 0 };
const lateFindings = [];
const earlyFindings = [];

for (const f of files) {
  const r = JSON.parse(readFileSync(`checkpoints/${f}`, "utf8"));
  const seq = Number(r.seq);
  if (f !== `${String(seq).padStart(6, "0")}.json`) { console.error(`${f}: filename does not match seq`); errors++; }
  if (expectedSeq !== null && seq !== expectedSeq) { console.error(`${f}: sequence gap, expected ${expectedSeq}`); errors++; }
  if (prev !== null && r.prev !== prev) { console.error(`${f}: prev does not match previous commitment`); errors++; }
  if (seq === 0 && r.prev !== "0".repeat(64)) { console.error(`${f}: genesis prev is not zeros`); errors++; }

  if (!KNOWN.has(r.scheme)) {
    console.error(`${f}: unknown scheme ${JSON.stringify(r.scheme)}`);
    errors++;
  } else if (r.scheme === V2) {
    v2++;
    if (typeof r.published_at !== "string" || !ISO.test(r.published_at)) {
      console.error(`${f}: v2 record without a well-formed published_at`);
      errors++;
    } else if (Date.parse(r.published_at) > nowMs + STEP_MS) {
      console.error(`${f}: note: published_at ${r.published_at} is in the future`);
    }
  } else {
    v1++;
    if (Object.prototype.hasOwnProperty.call(r, "published_at")) unsignedTimes.push(f);
  }

  if (!verify(null, Buffer.from(canonical(r)), pub, Buffer.from(r.sig, "base64"))) {
    console.error(`${f}: signature invalid`);
    errors++;
  }

  // The token. Required for v2; optional for v1, which predates it, but never ignored when present.
  const tokenPath = `tokens/${String(seq).padStart(6, "0")}.tsr`;
  if (!existsSync(tokenPath)) {
    tokenStats.missing++;
    if (r.scheme === V2) {
      console.error(`${f}: v2 record has no token at ${tokenPath} - not counted as compliant`);
      errors++;
    }
  } else {
    const t = verifyToken(tokenPath, Buffer.from(canonical(r)));
    if (!t.ok) {
      console.error(`${f}: token does not cover this record (${t.detail})`);
      errors++;
      tokenStats.invalid++;
    } else {
      tokenStats.verified++;
      // The writer publishes a checkpoint AT the start of the interval it attests (000000 is stamped
      // 20:15:00Z and committed at 20:15:00Z), so the boundary a token must follow is interval_start,
      // not its end. A token earlier than the interval start is "early" and is a different fault.
      const boundary = Math.floor(Date.parse(r.interval_start_utc) / STEP_MS) * STEP_MS;
      const late = t.genTimeMs - boundary;
      if (late > GRACE_MS) {
        tokenStats.late++;
        lateFindings.push({ file: f, seconds: Math.round(late / 1000), genTime: t.detail });
        console.error(`${f}: token time ${t.detail} is ${Math.round(late / 1000)}s after the boundary (grace ${GRACE_MS / 1000}s)`);
        if (REQUIRE_TIMELY) errors++;
      } else if (late < 0) {
        tokenStats.early++;
        earlyFindings.push({ file: f, seconds: Math.round(-late / 1000), genTime: t.detail });
        console.error(`${f}: token time ${t.detail} is ${Math.round(-late / 1000)}s BEFORE the boundary it attests`);
        if (REQUIRE_TIMELY) errors++;
      }
    }
  }

  prev = r.commitment; expectedSeq = seq + 1;
}

if (unsignedTimes.length > 0) {
  console.error(
    `note: ${unsignedTimes.length} v1 record(s) carry published_at, which v1 does NOT sign (${unsignedTimes
      .slice(0, 3)
      .join(", ")}${unsignedTimes.length > 3 ? ", ..." : ""}); treat those values as unverified`
  );
}
console.log(
  `checked ${files.length} checkpoints, ${errors} errors, ${v1} v1 / ${v2} v2, head ${files[files.length - 1]}`
);
console.log(
  `tokens: ${tokenStats.verified} verified, ${tokenStats.missing} missing, ${tokenStats.late} late, ${tokenStats.early} early, ${tokenStats.invalid} invalid (grace ${GRACE_MS / 1000}s${REQUIRE_TIMELY ? ", lateness enforced" : ", lateness reported only"})`
);
// The lateness belongs to the third party, not to the publisher. Saying so in the output is the point: a
// reader must be able to tell a token's finding from a writer's claim, because only one of them can be
// backdated into place.
if (lateFindings.length > 0) {
  console.log(
    `LATE TOKENS, found by the TSA and not claimed by the writer: ${lateFindings.length} record(s) - ` +
      lateFindings
        .slice(0, 8)
        .map((l) => `${l.file.replace(".json", "")} +${l.seconds}s`)
        .join(", ") +
      (lateFindings.length > 8 ? `, and ${lateFindings.length - 8} more` : "")
  );
  console.log(
    `  the longest was ${Math.max(...lateFindings.map((l) => l.seconds))}s after the boundary it attests (grace ${GRACE_MS / 1000}s)`
  );
}
if (earlyFindings.length > 0) {
  console.log(
    `TOKENS BEFORE THEIR BOUNDARY: ${earlyFindings.length} record(s) - ` +
      earlyFindings
        .slice(0, 8)
        .map((l) => `${l.file.replace(".json", "")} -${l.seconds}s`)
        .join(", ")
  );
}
process.exit(errors === 0 ? 0 : 1);
