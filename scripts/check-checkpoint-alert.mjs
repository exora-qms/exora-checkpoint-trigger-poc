#!/usr/bin/env node
/**
 * The freshness and missed-interval alert, as an exit code a monitor can fire on.
 *
 * This is the instrument the external trigger needs to be watched BY, and the rule it encodes is the one
 * the sponsor set: a chain can be complete and still be late, so completeness is never the alert condition.
 * The alert condition is the schedule - boundaries that have passed with no checkpoint - and the age of the
 * newest one.
 *
 * It is deliberately a separate process from the writer. A monitor that lives inside the thing it monitors
 * reports the writer's opinion of itself; this reads the published record and knows nothing else.
 *
 * Usage:
 *   node scripts/check-checkpoint-alert.mjs --repo <clone> [--max-age-minutes 30] [--json]
 * Exit: 0 fresh, 1 ALERT, 2 cannot measure.
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const args = process.argv.slice(2);
const flag = (name) => {
  const i = args.indexOf(name);
  return i === -1 ? undefined : args[i + 1];
};

const REPO = flag("--repo");
const MAX_AGE_MINUTES = Number(flag("--max-age-minutes") ?? 30);
const asJson = args.includes("--json");
if (!REPO) {
  console.error("checkpoint alert: no --repo; refusing to report a state it cannot measure");
  process.exit(2);
}
const DIR = join(REPO, "checkpoints");
if (!existsSync(DIR)) {
  console.error(
    `checkpoint alert: ${DIR} does not exist; refusing to report a state it cannot measure`
  );
  process.exit(2);
}

const STEP_MS = 15 * 60 * 1000;
const records = readdirSync(DIR)
  .filter((f) => f.endsWith(".json"))
  .sort()
  .map((f) => JSON.parse(readFileSync(join(DIR, f), "utf8")));
if (records.length === 0) {
  console.error("checkpoint alert: nothing published at all");
  process.exit(1);
}

const now = Date.now();
const grid = (ms) => Math.floor(ms / STEP_MS) * STEP_MS;
const head = records[records.length - 1];
const headBoundary = grid(Date.parse(head.interval_start_utc));
const ageMinutes = (now - headBoundary) / 60000;
const missed = Math.round((grid(now) - headBoundary) / STEP_MS);
const missedBoundaries = Array.from({ length: Math.max(0, missed) }, (_, i) =>
  new Date(headBoundary + (i + 1) * STEP_MS).toISOString().replace(".000Z", "Z")
);

const alert = ageMinutes > MAX_AGE_MINUTES || missed > 0;
const state = {
  measured_at: new Date(now).toISOString().replace(".000Z", "Z"),
  head_seq: head.seq,
  head_interval_start_utc: head.interval_start_utc,
  age_minutes: Number(ageMinutes.toFixed(1)),
  boundaries_missed: missed,
  missed_boundaries: missedBoundaries,
  threshold_minutes: MAX_AGE_MINUTES,
  verdict: alert ? "ALERT" : "OK"
};

if (asJson) {
  console.log(JSON.stringify(state, null, 2));
} else if (alert) {
  console.error(
    `CHECKPOINT ALERT: head ${head.seq} covers ${head.interval_start_utc} and ${missed} boundary(ies) have passed with no checkpoint ` +
      `(${missedBoundaries.slice(0, 4).join(", ")}${missedBoundaries.length > 4 ? ", ..." : ""}); the newest record is ${state.age_minutes} minutes old, threshold ${MAX_AGE_MINUTES}`
  );
} else {
  console.log(
    `checkpoint alert: OK - head ${head.seq} at ${head.interval_start_utc}, ${state.age_minutes} minutes old, no boundary unsatisfied`
  );
}
process.exit(alert ? 1 : 0);
