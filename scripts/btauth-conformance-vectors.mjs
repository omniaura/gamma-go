// Generates testdata/btauth/v1/vectors.json, the btauth/1 conformance vectors
// that gamma-go's Go verifier and ditto-cli's TypeScript signer both test
// against. See testdata/btauth/v1/README.md for the format.
//
// Signatures come from @polkadot/keyring, the library ditto-cli's signer
// uses, so they are independent of this module's Go code. Only the public
// Substrate dev keys (//Alice, //Bob, //Charlie) appear. ed25519 signatures
// are deterministic; sr25519 ones are randomized, so regenerating changes
// them (each recorded one is still a known-good signature).
//
//   npm i --prefix /tmp/btauth-gen @polkadot/keyring@14.0.3 @polkadot/util@14.0.3 @polkadot/util-crypto@14.0.3
//   POLKADOT_FROM=/tmp/btauth-gen node scripts/btauth-conformance-vectors.mjs > testdata/btauth/v1/vectors.json
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import path from "node:path";

const from = process.env.POLKADOT_FROM;
if (!from) {
  console.error("set POLKADOT_FROM to a directory with @polkadot/keyring, util and util-crypto installed");
  process.exit(2);
}
const require = createRequire(path.join(path.resolve(from), "noop.js"));
const { Keyring, packageInfo: keyringInfo } = require("@polkadot/keyring");
const { u8aToHex, u8aWrapBytes, packageInfo: utilInfo } = require("@polkadot/util");
const { cryptoWaitReady, packageInfo: cryptoInfo } = require("@polkadot/util-crypto");

await cryptoWaitReady();

// Every vector is verified at this instant. It is a whole number of
// milliseconds so verifiers that keep time in ms see exactly the same value.
const NOW = 1752076800000000000n;
const MAX_AGE_NS = 10_000_000_000n;
const SKEW_NS = 2_000_000_000n;

const pairs = {};
const keyList = [];
for (const scheme of ["sr25519", "ed25519"]) {
  for (const who of ["Alice", "Bob", "Charlie"]) {
    const name = `${who.toLowerCase()}-${scheme}`;
    const uri = `//${who}`;
    pairs[name] = new Keyring({ type: scheme, ss58Format: 42 }).addFromUri(uri);
    keyList.push({ name, uri, scheme, ss58: pairs[name].address });
  }
}
const RECEIVER = pairs["bob-sr25519"].address;

const hex = (b) => Buffer.from(b).toString("hex");
const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const utf8 = (s) => new TextEncoder().encode(s);

const BINARY = Uint8Array.from([...Array(256).keys(), 0xc3, 0x28, 0x0a, 0x0d, 0x00, 0xff, 0xfe]);
const GOLDEN_BODY = utf8('{"prompt": "hello"}');

function sign({ key, method, url, body = new Uint8Array(), nonce = NOW, receiver = RECEIVER }) {
  const pair = pairs[key];
  const scheme = pair.type;
  const u = new URL(url);
  const target = `${u.pathname}${u.search}`;
  const bodySha256 = sha256(body);
  const payload = ["btauth/1", scheme, method.toUpperCase(), target, bodySha256, nonce.toString(), pair.address, receiver].join("\n");
  const signature = u8aToHex(pair.sign(utf8(payload)));
  const headers = {
    "X-Bittensor-Version": "1",
    "X-Bittensor-Hotkey": pair.address,
    "X-Bittensor-Receiver": receiver,
    "X-Bittensor-Nonce": nonce.toString(),
    "X-Bittensor-Signature": signature,
  };
  if (scheme === "ed25519") headers["X-Bittensor-Crypto"] = "ed25519";
  return {
    key, method, url, target, bodyHex: hex(body), nonce: nonce.toString(), receiver,
    bodySha256, payload, signature, deterministic: scheme === "ed25519", headers,
  };
}

// The request a server receives: the signer's headers (as [name, value]
// pairs, so a header can repeat), optionally changed.
function received(s, { target = s.target, headers, expect }) {
  const list = headers ?? Object.entries(s.headers);
  return { method: s.method, target, bodyHex: s.bodyHex, headers: list, expect };
}

const ACCEPT = { result: "accept" };
const refuse = (kind) => ({ result: "refuse", kind });
const replace = (s, name, value) => Object.entries(s.headers).map(([k, v]) => [k, k === name ? value : v]);
const flipFirstByte = (sig) => `0x${(parseInt(sig.slice(2, 4), 16) ^ 0x01).toString(16).padStart(2, "0")}${sig.slice(4)}`;

const vectors = [];
function add(name, description, signInput, verify = {}) {
  const s = sign(signInput);
  vectors.push({ name, description, sign: s, verify: received(s, { expect: ACCEPT, ...verify(s) }) });
}
const plain = () => ({});

for (const scheme of ["sr25519", "ed25519"]) {
  const alice = `alice-${scheme}`;
  add(`${scheme}-post-json`, "POST with a JSON body and a query string.",
    { key: alice, method: "POST", url: "http://miner.test/generate?stream=false", body: GOLDEN_BODY }, plain);
  add(`${scheme}-get-empty-body-encoded-target`, "GET with no body: the body hash is sha256 of zero bytes. The target keeps its percent-encoding (%2F stays encoded) and its query exactly as sent.",
    { key: alice, method: "GET", url: "http://miner.test/v1/a%20b/c%2Fd?x=1&y=%41&z=a+b" }, plain);
  add(`${scheme}-binary-body`, "PUT with a binary body (every byte value, then invalid UTF-8): the hash is over the raw bytes.",
    { key: alice, method: "PUT", url: "http://miner.test/v1/blob", body: BINARY }, plain);
  add(`${scheme}-lowercase-method`, "A lowercase method is uppercased in the payload; the server rebuilds it from the received method.",
    { key: alice, method: "patch", url: "http://miner.test/v1/items/7?dry_run=1", body: utf8('{"name":"x"}') }, plain);
  add(`${scheme}-bytes-wrapped-signature`, "A signature over <Bytes>payload</Bytes> (what polkadot.js signRaw makes) is refused: btauth/1 signs the raw payload only.",
    { key: alice, method: "POST", url: "http://miner.test/generate?stream=false", body: GOLDEN_BODY },
    (s) => ({
      headers: replace(s, "X-Bittensor-Signature", u8aToHex(pairs[alice].sign(u8aWrapBytes(utf8(s.payload))))),
      expect: refuse("bad_signature"),
    }));
  add(`${scheme}-wrong-hotkey`, "X-Bittensor-Hotkey names //Charlie, but //Alice signed: the payload is rebuilt with Charlie as sender and checked against Charlie's key.",
    { key: alice, method: "POST", url: "http://miner.test/generate?stream=false", body: GOLDEN_BODY },
    (s) => ({ headers: replace(s, "X-Bittensor-Hotkey", pairs[`charlie-${scheme}`].address), expect: refuse("bad_signature") }));
  add(`${scheme}-bad-signature`, "The first signature byte is flipped.",
    { key: alice, method: "POST", url: "http://miner.test/generate?stream=false", body: GOLDEN_BODY },
    (s) => ({ headers: replace(s, "X-Bittensor-Signature", flipFirstByte(s.signature)), expect: refuse("bad_signature") }));
}

add("nonce-at-max-age", "The nonce is exactly 10 s before now: still fresh (the limit is inclusive).",
  { key: "alice-ed25519", method: "GET", url: "http://miner.test/v1/models", nonce: NOW - MAX_AGE_NS }, plain);
add("nonce-expired", "The nonce is 10 s and 1 ns before now.",
  { key: "alice-ed25519", method: "GET", url: "http://miner.test/v1/models", nonce: NOW - MAX_AGE_NS - 1n },
  () => ({ expect: refuse("stale_request") }));
add("nonce-at-max-skew", "The nonce is exactly 2 s after now: still accepted (the skew is inclusive).",
  { key: "alice-ed25519", method: "GET", url: "http://miner.test/v1/models", nonce: NOW + SKEW_NS }, plain);
add("nonce-future", "The nonce is 2 s and 1 ns after now.",
  { key: "alice-ed25519", method: "GET", url: "http://miner.test/v1/models", nonce: NOW + SKEW_NS + 1n },
  () => ({ expect: refuse("stale_request") }));
add("wrong-receiver", "Signed for //Charlie, sent to a service whose hotkey is //Bob.",
  { key: "alice-sr25519", method: "POST", url: "http://miner.test/generate?stream=false", body: GOLDEN_BODY, receiver: pairs["charlie-sr25519"].address },
  () => ({ expect: refuse("wrong_receiver") }));

// The four strict cases approved on 2026-12-10 (backend#5709).
add("strict-duplicate-header", "X-Bittensor-Signature is sent twice with the same value. Every btauth header must appear exactly once.",
  { key: "alice-sr25519", method: "POST", url: "http://miner.test/generate?stream=false", body: GOLDEN_BODY },
  (s) => ({ headers: [...Object.entries(s.headers), ["X-Bittensor-Signature", s.signature]], expect: refuse("malformed_auth") }));
add("strict-0x0X-signature-prefix", "The signature is 0x0X followed by the 128 valid hex digits. Only 0x plus exactly 128 hex digits is accepted.",
  { key: "alice-ed25519", method: "POST", url: "http://miner.test/generate?stream=false", body: GOLDEN_BODY },
  (s) => ({ headers: replace(s, "X-Bittensor-Signature", `0x0X${s.signature.slice(2)}`), expect: refuse("malformed_auth") }));
add("strict-empty-version", "X-Bittensor-Version is present but empty: that is a btauth/1 claim, and it is malformed.",
  { key: "alice-ed25519", method: "POST", url: "http://miner.test/generate?stream=false", body: GOLDEN_BODY },
  (s) => ({ headers: replace(s, "X-Bittensor-Version", ""), expect: refuse("malformed_auth") }));
add("strict-absolute-form-target", "The client signed path plus query; the server received the absolute form (as a forward proxy is sent) and reduces it to the same path plus query.",
  { key: "alice-sr25519", method: "GET", url: "http://api.heyditto.test/v1/a%20b?x=1" },
  (s) => ({ target: "http://api.heyditto.test/v1/a%20b?x=1" }));

const out = {
  format: "btauth-conformance-vectors/1",
  protocol: "btauth/1",
  generator: {
    script: "scripts/btauth-conformance-vectors.mjs",
    libraries: {
      "@polkadot/keyring": keyringInfo.version,
      "@polkadot/util": utilInfo.version,
      "@polkadot/util-crypto": cryptoInfo.version,
    },
  },
  verifier: {
    nowNs: NOW.toString(),
    maxAgeMs: Number(MAX_AGE_NS / 1_000_000n),
    allowedSkewMs: Number(SKEW_NS / 1_000_000n),
    receivers: [RECEIVER],
  },
  keys: keyList,
  vectors,
};
process.stdout.write(`${JSON.stringify(out, null, 1)}\n`);
