/**
 * RFC 3161 in plain JavaScript: build the request, read the answer.
 *
 * Why this exists when scripts/timestamp.mjs already shells out to openssl: the trigger that must obtain
 * the token is going to run somewhere that is not this sandbox and not GitHub, and the fewer binaries that
 * place must carry the better. This module has no dependencies at all - it encodes the TimeStampReq by
 * hand, posts it, and reads the PKIStatus out of the answer - so the same code runs in Node and in a
 * Worker. Verification stays with openssl, offline, in CI: obtaining a token and proving one are different
 * jobs and only the first has to happen at the boundary.
 *
 * What it does not do: it does not verify the token's signature, does not parse genTime, and does not decide
 * whether the token is timely. Those belong to verify.mjs, which has the pinned certificate and the grace
 * window. A client that graded its own homework would be the thing this whole build is against.
 */

const derLen = (n) => {
  if (n < 0x80) return [n];
  const bytes = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return [0x80 | bytes.length, ...bytes];
};
const tlv = (tag, body) => [tag, ...derLen(body.length), ...body];
const seq = (...parts) => tlv(0x30, parts.flat());
const integer = (n) => {
  const bytes = [];
  let v = BigInt(n);
  do {
    bytes.unshift(Number(v & 0xffn));
    v >>= 8n;
  } while (v > 0n);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, bytes);
};
const oid = (arcs) => {
  const body = [arcs[0] * 40 + arcs[1]];
  for (const arc of arcs.slice(2)) {
    const chunk = [];
    let v = arc;
    do {
      chunk.unshift(v & 0x7f);
      v >>= 7;
    } while (v > 0);
    for (let i = 0; i < chunk.length - 1; i++) chunk[i] |= 0x80;
    body.push(...chunk);
  }
  return tlv(0x06, body);
};
const octets = (buf) => tlv(0x04, [...buf]);

/** The DER TimeStampReq for a SHA-256 digest, asking the TSA to include its certificate. */
export function buildTimeStampRequest(digest, nonce) {
  return Uint8Array.from(
    seq(
      integer(1),
      seq(seq(oid([2, 16, 840, 1, 101, 3, 4, 2, 1]), tlv(0x05, [])), octets(digest)),
      integer(nonce),
      tlv(0x01, [0xff])
    )
  );
}

/** Reads the PKIStatus out of a TimeStampResp. 0 granted, 1 grantedWithMods, anything else is a refusal. */
export function readStatus(response) {
  let i = 0;
  const readLen = () => {
    const first = response[i++];
    if (first < 0x80) return first;
    const count = first & 0x7f;
    let len = 0;
    for (let k = 0; k < count; k++) len = (len << 8) | response[i++];
    return len;
  };
  if (response[i++] !== 0x30) return { ok: false, detail: "response is not a SEQUENCE" };
  readLen();
  if (response[i++] !== 0x30) return { ok: false, detail: "response has no PKIStatusInfo" };
  readLen();
  if (response[i++] !== 0x02) return { ok: false, detail: "PKIStatusInfo has no status INTEGER" };
  const len = readLen();
  let status = 0;
  for (let k = 0; k < len; k++) status = (status << 8) | response[i++];
  return { ok: status === 0 || status === 1, status };
}

/** Asks the TSA for a token over these bytes. Throws on any refusal: no token, no record. */
export async function requestTokenJs(
  bytes,
  { url = "https://freetsa.org/tsr", timeoutMs = 20000, crypto: c } = {}
) {
  const webcrypto = c ?? globalThis.crypto;
  const digest = new Uint8Array(await webcrypto.subtle.digest("SHA-256", bytes));
  const nonceBytes = new Uint8Array(8);
  webcrypto.getRandomValues(nonceBytes);
  const nonce = nonceBytes.reduce((acc, b) => (acc << 8n) | BigInt(b), 0n) & 0x7fffffffffffffffn;
  const body = buildTimeStampRequest(digest, nonce);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/timestamp-query" },
      body,
      signal: controller.signal
    });
  } finally {
    clearTimeout(timer);
  }
  if (!response.ok) throw new Error(`the TSA answered ${response.status}`);
  const token = new Uint8Array(await response.arrayBuffer());
  if (token.length === 0) throw new Error("the TSA returned an empty token");
  const status = readStatus(token);
  if (!status.ok) throw new Error(`the TSA refused: PKIStatus ${status.status ?? status.detail}`);
  return token;
}
