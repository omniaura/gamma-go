// Generates btauth/testdata/polkadot-vectors.json with @polkadot/keyring,
// an implementation independent of this module (and the one ditto-cli's
// TypeScript signer uses). Public dev keys only.
//
//   npm i @polkadot/keyring@13 @polkadot/util-crypto@13 @polkadot/util@13
//   node scripts/polkadot-vectors.mjs > btauth/testdata/polkadot-vectors.json
import { createHash } from "node:crypto";
import { Keyring } from "@polkadot/keyring";
import { u8aToHex } from "@polkadot/util";
import { cryptoWaitReady } from "@polkadot/util-crypto";

await cryptoWaitReady();
const bob = new Keyring({ type: "sr25519", ss58Format: 42 }).addFromUri("//Bob").address;

const cases = [
  { name: "golden", method: "POST", target: "/generate?stream=false", body: '{"prompt": "hello"}', nonce: "1752076800000000000" },
  { name: "get-empty-body-encoded-target", method: "GET", target: "/v1/a%20b/c%2Fd?x=1&y=%41&z=a+b", body: "", nonce: "1800000000123456789" },
  { name: "unicode-body", method: "PUT", target: "/v1/chat/completions", body: '{"content":"héllo ✓"}', nonce: "1800000000000000001" },
];

const out = { receiver: bob, vectors: [] };
for (const type of ["sr25519", "ed25519"]) {
  const pair = new Keyring({ type, ss58Format: 42 }).addFromUri("//Alice");
  for (const c of cases) {
    const bodySha256 = createHash("sha256").update(c.body).digest("hex");
    const payload = ["btauth/1", type, c.method, c.target, bodySha256, c.nonce, pair.address, bob].join("\n");
    out.vectors.push({
      ...c, scheme: type, sender: pair.address, bodySha256, payload,
      signature: u8aToHex(pair.sign(new TextEncoder().encode(payload))),
    });
  }
}
console.log(JSON.stringify(out, null, 1));
