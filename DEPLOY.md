# Deploying the external trigger (proof of concept, synthetic only)

Nothing here has run. This note is what the deploying agent needs, and the measurement it will be judged
by is fixed in section 6 before the first result exists.

## 1. What is being built

A Cloudflare Worker on the free plan that fires on its own cron, writes one checkpoint per 15-minute
boundary into a **new, synthetic-only public repository**, obtains an RFC 3161 token for each record from a
public time-stamp authority inside that same invocation, and writes its own timing record. The existing
`exora-qms/exora-checkpoint-attestations` chain and its signing seed are not touched.

Constraints that bind the deployment: no card, no paid plan, no trial that becomes a charge; synthetic data
only; one account, one trigger, one purpose.

## 2. The repository

Create `exora-qms/exora-checkpoint-trigger-poc` (public), with an initial commit containing:

- `keys/signing-key.pub.jwk.json` - the public half of a fresh Ed25519 key generated at deploy time
- `keys/freetsa-cacert.pem`, `keys/freetsa-tsa.crt` - the pinned TSA certificate, copied from the existing
  repository's `keys/`
- `scripts/verify.mjs`, `scripts/timestamp.mjs` - copied unchanged from the existing repository, so the
  proof is checked by the same verifier rather than a reimplementation
- `README.md` stating in one line that the contents are synthetic and that no business data is published

## 3. The key

Generate a fresh Ed25519 keypair for this repository and nothing else. The public half goes into
`keys/signing-key.pub.jwk.json` in the initial commit; the private half becomes the Worker secret
`SIGNING_JWK` (the full JWK JSON, including `d` and `x`). It must never be committed and never leave the
Worker's secret store.

## 4. The token

The Worker imports `scripts/timestamp-js.mjs` (bundled by the deploy tool) and asks `https://freetsa.org/tsr`
for a token over each record's canonical text. No account, no key, no quota is known to apply.

## 5. The deployment

- `wrangler.toml`: `name = "exora-checkpoint-trigger"`, `main = "worker/checkpoint-trigger.js"`,
  `compatibility_date` recent enough for WebCrypto Ed25519, and `[triggers] crons = ["*/15 * * * *"]`.
- Secrets: `SIGNING_JWK`, `GH_TOKEN` (fine-grained, contents:write, scoped to that one repository).
- Vars: `GH_REPO="exora-qms/exora-checkpoint-trigger-poc"`, `GH_BRANCH="main"`, `TSA_URL`, `MAX_PER_RUN="1"`.
- Subrequest budget: Workers Free allows 50 per invocation; one interval costs about a dozen. `MAX_PER_RUN`
  of 1 keeps a normal run at roughly 15 and leaves room for a short catch-up. If a run reports
  `left_behind` greater than zero repeatedly, that is the carrier failing the cadence and it is a finding,
  not a reason to raise `MAX_PER_RUN` past what the budget allows.
- CPU: Workers Free allows 10 ms of CPU per invocation. A Worker that exceeds it fails rather than
  degrading, so the first manual firing is the measurement. If it fails on CPU, the finding is "zero cost is
  satisfiable in principle and this carrier cannot do it in practice", and it stops there.

## 6. The measurement, fixed before the first run

- **Window**: the first 96 consecutive boundaries from genesis (`000000` to `000095`), i.e. 24 hours of the
  trigger's own clock. If the trigger misses boundaries, the window is stated as "the first 96 boundaries
  attempted" and the misses are counted rather than the window being extended silently.
- **Inside 300 seconds**: a boundary counts as met when its record's token genTime falls in
  `[boundary, boundary + 300s]`. That is the same grace the verifier uses, so the number and the verdict
  cannot disagree.
- **Reported**: boundaries attempted, inside 300 s, outside 300 s, worst lateness in seconds, median
  lateness, and the `verify.mjs --require-timely` exit code on a fresh clone of the repository.
- **Verdict rule**: the requirement is a 15-minute maximum, so it is met only when every boundary in the
  window is inside 300 s. Anything else is reported as the number, not as "mostly compliant".
- **Independence**: the timing comes from the TSA's genTime, not from the Worker's log and not from the
  commit dates. The Worker's own `trigger/NNNNNN.json` records are corroboration and are never the evidence.

## 7. What would make this fail as a proof

- The trigger firing from GitHub's scheduler rather than its own: check the run source, not the commit.
- A token obtained after publication: the token must be requested inside the same invocation, before the
  commit, which is the order the Worker implements.
- A window shortened or restarted after a bad result. The window is fixed here, before the first run.

## 8. How a stranger checks a record, with no secret at all

The only thing a reader needs to verify a record in the POC repository is the public half of its signing
key, at `keys/signing-key.pub.jwk.json`, plus the pinned TSA certificate at `keys/freetsa-cacert.pem` and
`keys/freetsa-tsa.crt`. All three are public and committed. With them:

```
git clone <poc repository> && cd <poc repository>
node scripts/verify.mjs                  # chain continuity, every signature, every token
node scripts/verify.mjs --require-timely # the same, with lateness as a failure
```

`verify.mjs` needs no token, no account and no credential: it reads the records, checks each Ed25519
signature against the pinned public key, checks each token against the pinned TSA certificate, and prints
the lateness per record. That is the whole relationship - the deployer holds the private half and nobody
else does, and a reader holds nothing but what is published. If a POC record could not be checked this way,
the POC would be a claim with a repository attached rather than a proof.

## 9. What happens if the Worker exceeds the 10 ms CPU budget, written down before it happens

The invocation fails. No record is written for that boundary, no token is obtained, no commit is made. The
boundary is then a missed one, and `scripts/check-checkpoint-alert.mjs` reports it on the next run as a
missed boundary with its age - which is the same instrument that already fires on the existing chain's real
gaps.

That is the outcome to report, not to work around. The three workarounds are all excluded in advance: no
paid plan, no second account to spread the load, and no moving the work back to GitHub's scheduler, because
each of those would turn "the free carrier cannot hold the cadence" into "we did not measure it". If the
budget is exceeded, the finding is that zero cost is satisfiable in principle and this carrier cannot do it
in practice, and the decision that follows is his.

## 10. Which files exist in the repository, and which travel with this note

Two files this deployment needs are **not published anywhere yet** and travel with the note that carries
this document. A deploy note that names a file nobody can fetch is a defect, so they are named here:

| file                                              | where it comes from                                              | published?                                                                                                             |
| ------------------------------------------------- | ---------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `worker/checkpoint-trigger.js`                    | travels with this note                                           | no - written for this POC, never run                                                                                   |
| `scripts/timestamp-js.mjs`                        | travels with this note                                           | no - the JS RFC 3161 client; the repository's `scripts/timestamp.mjs` shells out to openssl and cannot run in a Worker |
| `scripts/check-checkpoint-alert.mjs`              | travels with this note                                           | no - the freshness and missed-interval alert                                                                           |
| `scripts/verify.mjs`, `scripts/timestamp.mjs`     | copy from `exora-qms/exora-checkpoint-attestations` at `2faa5fe` | yes                                                                                                                    |
| `keys/freetsa-cacert.pem`, `keys/freetsa-tsa.crt` | copy from the same repository                                    | yes                                                                                                                    |

The first three must be committed into the POC repository before the Worker is deployed, because the Worker
imports `../scripts/timestamp-js.mjs` and a reader verifies with `scripts/verify.mjs`.
