/**
 * The external trigger: a Worker that publishes a checkpoint on a schedule it controls.
 *
 * WHY THIS EXISTS. GitHub's scheduler fired this project's 15-minute cron roughly hourly - 9 runs on
 * 21 December, gaps of 59 to 85 minutes, every run green - so the 15-minute maximum was unreachable on the
 * mechanism, not merely unmet by it. This Worker is the alternative mechanism, and its point is that the
 * timing it records is its own clock's: the boundary it publishes, when it started, when it finished, and a
 * token from a time-stamp authority obtained inside that window. A late record is late by the trigger's
 * clock, which nobody at this end sets.
 *
 * IT HAS NEVER RUN. No claim is made about its CPU budget until it is measured on the carrier: Cloudflare
 * Workers Free allows 5 cron triggers and 10 ms of CPU per invocation, and a Worker that exceeds the budget
 * fails rather than degrading. It publishes to its own synthetic proof-of-concept repository with a key
 * generated for that purpose, so the production chain and its signing key are untouched.
 *
 * THE SUBREQUEST BUDGET IS THE REAL DESIGN CONSTRAINT, not the CPU: Workers Free allows 50 subrequests per
 * invocation and one interval costs about a dozen (three blobs, one tree, one commit, one ref update, plus
 * reads). So it publishes at most MAX_PER_RUN intervals per firing and says in its own record how many it
 * left behind, rather than letting a burst look like a schedule.
 *
 * Env: GH_TOKEN, GH_REPO (owner/name), GH_BRANCH (default main), SIGNING_JWK (Ed25519 private JWK, JSON),
 *      TSA_URL (default https://freetsa.org/tsr), MAX_PER_RUN (default 1).
 */
import { requestTokenJs } from "../scripts/timestamp-js.mjs";

const STEP_MS = 15 * 60 * 1000;
const API = "https://api.github.com";
const enc = new TextEncoder();

const b64 = (bytes) => {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
};

// GitHub's blob API stores the bytes that remain after base64-decoding `content`. So `content` must be the
// base64 OF THE BYTES, never the text with `encoding: "base64"` alongside it: the API decodes whatever it is
// given, and a raw JSON string decodes to garbage. That is the defect this line replaces - checkpoints were
// stored as binary that no reader could parse, while the token file, which was already encoded, survived.
// Exported so the self-test exercises this exact line rather than a copy of it.
export const blobBody = (bytes) => JSON.stringify({ content: b64(bytes), encoding: "base64" });
const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
// Base64 to bytes to text: atob alone yields one character per byte, which is only the same string when the
// bytes happen to be ASCII.
const decode = (text) =>
  new TextDecoder().decode(
    Uint8Array.from(atob(text.replace(/\n/g, "")), (c) => c.charCodeAt(0))
  );
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const grid = (ms) => Math.floor(ms / STEP_MS) * STEP_MS;

async function sha256(...parts) {
  const buf = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    buf.set(p, o);
    o += p.length;
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
}

async function gh(env, path, init = {}) {
  const response = await fetch(`${API}${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${env.GH_TOKEN}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "exora-checkpoint-trigger",
      "Content-Type": "application/json",
      ...(init.headers ?? {})
    }
  });
  if (!response.ok) {
    throw new Error(
      `github ${init.method ?? "GET"} ${path} -> ${response.status}: ${(await response.text()).slice(0, 200)}`
    );
  }
  return response.status === 204 ? null : response.json();
}

/** The published chain's tip and its genesis, read from the repository rather than remembered. */
async function readHead(env) {
  const ref = await gh(env, `/repos/${env.GH_REPO}/git/ref/heads/${env.GH_BRANCH}`);
  const commit = await gh(env, `/repos/${env.GH_REPO}/git/commits/${ref.object.sha}`);
  const tree = await gh(env, `/repos/${env.GH_REPO}/git/trees/${commit.tree.sha}?recursive=1`);
  const files = (tree.tree ?? []).filter(
    (t) => t.path.startsWith("checkpoints/") && t.path.endsWith(".json")
  );
  if (files.length === 0) {
    return { parentCommit: ref.object.sha, baseTree: commit.tree.sha, head: null, genesisMs: null };
  }
  const byPath = new Map(files.map((f) => [f.path, f.sha]));
  const read = async (path) => {
    const blob = await gh(env, `/repos/${env.GH_REPO}/git/blobs/${byPath.get(path)}`);
    return JSON.parse(decode(blob.content));
  };
  const head = await read([...byPath.keys()].sort().pop());
  // The genesis is the first record's boundary, read from the repository rather than configured: a chain
  // whose clock is a setting can be restarted by changing the setting.
  const genesisMs = byPath.has("checkpoints/000000.json")
    ? Date.parse((await read("checkpoints/000000.json")).interval_start_utc)
    : null;
  return { parentCommit: ref.object.sha, baseTree: commit.tree.sha, head, genesisMs };
}

function syntheticEvents(seq) {
  let s = (seq * 2654435761 + 7) >>> 0;
  const rnd = () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32;
  const out = [];
  const n = Math.floor(rnd() * 4);
  for (let i = 0; i < n; i++) {
    out.push(
      JSON.stringify({
        event_id: `ev-${seq}-${i}`,
        tenant: `tenant-${Math.floor(rnd() * 3)}`,
        action: i % 2 ? "case.view" : "case.create"
      })
    );
  }
  return out;
}

export default {
  async scheduled(controller, env) {
    const startedAt = Date.now();
    const summary = { trigger_started_at: iso(startedAt), published: [], left_behind: 0 };

    const { parentCommit, baseTree, head, genesisMs: storedGenesis } = await readHead(env);
    // The first run fixes the clock; every later boundary is that instant plus 15 minutes, so a trigger
    // that fires late cannot move the grid it is measured against.
    const genesisMs = head === null ? grid(startedAt) : storedGenesis;
    const lastSeq = head === null ? -1 : Number(head.seq);
    const target = Math.floor((startedAt - genesisMs) / STEP_MS);
    const maxPerRun = Number(env.MAX_PER_RUN ?? 1);
    const wanted = [];
    for (let seq = lastSeq + 1; seq <= target && wanted.length < maxPerRun; seq++) wanted.push(seq);
    summary.left_behind = Math.max(0, target - lastSeq - wanted.length);

    const key = await crypto.subtle.importKey(
      "jwk",
      JSON.parse(env.SIGNING_JWK),
      { name: "Ed25519" },
      false,
      ["sign"]
    );
    const pepper = await sha256(enc.encode("pepper\u0000"), enc.encode(env.SIGNING_JWK));
    const treeEntries = [];
    let prev = head?.commitment ?? "0".repeat(64);

    for (const seq of wanted) {
      const boundary = genesisMs + seq * STEP_MS;
      const intervalIso = iso(boundary);
      const leaves = [];
      for (const e of syntheticEvents(seq)) {
        leaves.push(
          await sha256(enc.encode("leaf\u0000"), pepper, enc.encode("\u0000"), enc.encode(e))
        );
      }
      let root;
      if (leaves.length === 0) {
        root = await sha256(enc.encode("empty"));
      } else {
        let level = leaves;
        while (level.length > 1) {
          const next = [];
          for (let i = 0; i < level.length; i += 2) {
            next.push(await sha256(enc.encode("node\u0000"), level[i], level[i + 1] ?? level[i]));
          }
          level = next;
        }
        root = level[0];
      }
      const prevBytes = Uint8Array.from(prev.match(/../g).map((h) => parseInt(h, 16)));
      const commitment = hex(
        await sha256(enc.encode("cp\u0000"), prevBytes, enc.encode(intervalIso), pepper, root)
      );
      const seq6 = String(seq).padStart(6, "0");
      const publishedAt = iso(Date.now());
      const canonical = `seq=${seq6}\ninterval_start_utc=${intervalIso}\nprev=${prev}\ncommitment=${commitment}\nscheme=exora-cp-v2:sha256-merkle+ed25519\npublished_at=${publishedAt}\n`;
      const sig = b64(
        new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, enc.encode(canonical)))
      );

      // The token is obtained HERE, by the trigger, for these exact bytes - so its genTime is the trigger's
      // clock and the lateness it exposes is the trigger's lateness, not the platform scheduler's.
      const token = await requestTokenJs(enc.encode(canonical), { url: env.TSA_URL });

      const record = JSON.stringify({
        seq: seq6,
        interval_start_utc: intervalIso,
        prev,
        commitment,
        scheme: "exora-cp-v2:sha256-merkle+ed25519",
        published_at: publishedAt,
        sig
      });
      const triggerRecord = JSON.stringify({
        seq: seq6,
        boundary: intervalIso,
        trigger_started_at: iso(startedAt),
        trigger_finished_at: iso(Date.now()),
        published_at: publishedAt
      });

      for (const [path, bytes] of [
        [`checkpoints/${seq6}.json`, enc.encode(record)],
        [`tokens/${seq6}.tsr`, token],
        [`trigger/${seq6}.json`, enc.encode(triggerRecord)]
      ]) {
        const blob = await gh(env, `/repos/${env.GH_REPO}/git/blobs`, {
          method: "POST",
          body: blobBody(bytes)
        });
        treeEntries.push({ path, mode: "100644", type: "blob", sha: blob.sha });
      }
      summary.published.push({
        seq: seq6,
        boundary: intervalIso,
        trigger_finished_at: iso(Date.now())
      });
      prev = commitment;
    }

    if (treeEntries.length > 0) {
      const tree = await gh(env, `/repos/${env.GH_REPO}/git/trees`, {
        method: "POST",
        body: JSON.stringify({ base_tree: baseTree, tree: treeEntries })
      });
      // The commit date is the last boundary published, so the commit cannot claim a time the record does
      // not attest - and the token is what says whether that time was met.
      const date = summary.published[summary.published.length - 1].boundary;
      const commit = await gh(env, `/repos/${env.GH_REPO}/git/commits`, {
        method: "POST",
        body: JSON.stringify({
          message: `checkpoint by the external trigger (${summary.published.map((p) => p.seq).join(", ")})`,
          tree: tree.sha,
          parents: [parentCommit],
          author: { name: "checkpoint-trigger", email: "checkpoint-trigger@exora.invalid", date },
          committer: { name: "checkpoint-trigger", email: "checkpoint-trigger@exora.invalid", date }
        })
      });
      await gh(env, `/repos/${env.GH_REPO}/git/refs/heads/${env.GH_BRANCH}`, {
        method: "PATCH",
        body: JSON.stringify({ sha: commit.sha, force: false })
      });
      summary.commit = commit.sha;
    }

    summary.trigger_finished_at = iso(Date.now());
    summary.cpu_note =
      "the carrier's CPU accounting is not visible from inside; this is wall clock, not CPU";
    console.log(JSON.stringify(summary));
    return new Response(JSON.stringify(summary), {
      headers: { "Content-Type": "application/json" }
    });
  },

  async fetch(request, env) {
    // A manual firing, for proving the mechanism without waiting for the schedule. Same code path.
    return this.scheduled({ scheduledTime: Date.now() }, env);
  }
};
