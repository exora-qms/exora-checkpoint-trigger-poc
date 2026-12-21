// RFC 3161 timestamps from a public TSA: the only clock in this repository that is not the publisher's.
//
// The writer asks a third party to sign "these exact bytes existed at this instant" and stores the
// answer next to the checkpoint. The publisher cannot backdate it: a token obtained at 06:00 carries
// 06:00 whatever the record claims, so a backfilled checkpoint's token exposes the lateness that the
// record's own timestamps were written to hide.
//
// What a token does NOT prove is stated in SCHEMA.md and repeated here because it is the whole
// boundary: it proves EXISTENCE at genTime, not PUBLICITY. Nobody learns anything from a token that
// was never published, and a token cannot witness that the public repository was updated.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const CA_FILE = "keys/freetsa-cacert.pem";
export const TSA_CERT = "keys/freetsa-tsa.crt";
const TSA_URL = process.env.CP_TSA_URL ?? "https://freetsa.org/tsr";
const TIMEOUT_MS = Number(process.env.CP_TSA_TIMEOUT_MS ?? 20000);

const withTemp = (fn) => {
  const dir = mkdtempSync(join(tmpdir(), "cp-ts-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

/** Requests a token for `bytes` from the public TSA. Throws on any failure: no token, no publication. */
export async function requestToken(bytes) {
  return withTemp(async (dir) => {
    const data = join(dir, "data.bin");
    const query = join(dir, "query.tsq");
    writeFileSync(data, bytes);
    execFileSync("openssl", ["ts", "-query", "-data", data, "-sha256", "-cert", "-out", query], {
      stdio: ["ignore", "ignore", "pipe"]
    });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    let response;
    try {
      response = await fetch(TSA_URL, {
        method: "POST",
        headers: { "Content-Type": "application/timestamp-query" },
        body: readFileSync(query),
        signal: controller.signal
      });
    } finally {
      clearTimeout(timer);
    }
    if (!response.ok) throw new Error(`the TSA answered ${response.status}`);
    const token = Buffer.from(await response.arrayBuffer());
    if (token.length === 0) throw new Error("the TSA returned an empty token");
    return token;
  });
}

/**
 * Verifies a token against `bytes` and returns its genTime.
 *
 * `ok` is false when the token does not cover these bytes or does not chain to the pinned TSA
 * certificate. `genTimeMs` is the third party's time, and is null when the token is invalid.
 */
export function verifyToken(tokenPath, bytes) {
  return withTemp((dir) => {
    const data = join(dir, "data.bin");
    writeFileSync(data, bytes);
    try {
      execFileSync(
        "openssl",
        ["ts", "-verify", "-in", tokenPath, "-data", data, "-CAfile", CA_FILE, "-untrusted", TSA_CERT],
        { stdio: ["ignore", "pipe", "pipe"] }
      );
    } catch (error) {
      return { ok: false, genTimeMs: null, detail: String(error.stderr ?? error.message).trim().split("\n").pop() };
    }
    const text = execFileSync("openssl", ["ts", "-reply", "-in", tokenPath, "-text"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"]
    });
    const line = text.split("\n").find((l) => l.trim().startsWith("Time stamp:"));
    if (!line) return { ok: false, genTimeMs: null, detail: "the token carries no time stamp" };
    const raw = line.replace("Time stamp:", "").trim().replace(/\.\d+/, "");
    const genTimeMs = Date.parse(raw);
    if (Number.isNaN(genTimeMs)) return { ok: false, genTimeMs: null, detail: `unparseable time stamp: ${raw}` };
    return { ok: true, genTimeMs, detail: raw };
  });
}
