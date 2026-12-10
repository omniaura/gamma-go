# btauth/1 conformance vectors

`vectors.json` is the one shared set of btauth/1 vectors. Two implementations
test against it, so drift between them fails a test:

- this module's Go signer and verifier (`btauth/conformance_test.go`);
- the TypeScript signer in
  [`ditto-assistant/ditto-cli`](https://github.com/ditto-assistant/ditto-cli)
  (`src/gamma/btauth.ts`), which keeps a copy pinned to a gamma-go commit and
  the file's sha256.

Every key is a public Substrate development key (`//Alice`, `//Bob`,
`//Charlie`, sr25519 and ed25519). None of them can hold value.

## Fields

Top level:

| Field | Meaning |
|---|---|
| `format` | `btauth-conformance-vectors/1`. A reader refuses any other value. |
| `protocol` | `btauth/1`, the payload tag. |
| `generator` | The script and the `@polkadot/*` versions that made the signatures. |
| `verifier.nowNs` | The verifier's clock for every vector, unix nanoseconds. It is a whole number of milliseconds. |
| `verifier.maxAgeMs`, `verifier.allowedSkewMs` | The freshness window: a nonce may be at most this old, and at most this far in the future. Both limits are inclusive. |
| `verifier.receivers` | The service's hotkeys (SS58). |
| `keys[]` | `name`, secret `uri`, `scheme` and the `ss58` address it must derive to. |

Each `vectors[]` entry has a `name`, a `description` and two parts.

`sign` is one signer call and what it must produce:

| Field | Meaning |
|---|---|
| `key` | Which `keys[]` entry signs. |
| `method` | The method as the caller passed it (may be lowercase). |
| `url` | The URL the client requests. |
| `target` | The request target derived from `url`: percent-encoded path plus `?query`, never decoded. |
| `bodyHex` | The exact body bytes, hex. Empty for no body. |
| `nonce` | Unix nanoseconds, decimal string (it does not fit a float64). |
| `receiver` | The receiver hotkey the request is signed for. |
| `bodySha256` | Lowercase hex sha256 of the body bytes. |
| `payload` | The exact signed bytes as a UTF-8 string: eight lines joined by `\n`, no trailing newline. |
| `signature` | A signature over `payload` made by `@polkadot/keyring`. |
| `deterministic` | `true` for ed25519: a signer must reproduce `signature` exactly. `false` for sr25519, whose signatures are randomized: `signature` is a known-good one that a verifier must accept, and a signer's own signature must verify instead. |
| `headers` | The exact header set the signer emits (name to value). `X-Bittensor-Crypto` appears only for ed25519. |

`verify` is the request a server receives and its verdict:

| Field | Meaning |
|---|---|
| `method` | The received method. |
| `target` | The raw request target as received. It may be absolute form (`http://host/path?q`); a server reduces that to path plus query before rebuilding the payload. |
| `bodyHex` | The received body bytes, hex. |
| `headers` | `[name, value]` pairs as received, so a header can repeat. Usually `sign.headers`; refusal vectors change one. |
| `expect` | `{"result": "accept"}`, or `{"result": "refuse", "kind": "<refusal kind>"}` with one of `malformed_auth`, `unsupported_scheme`, `wrong_receiver`, `stale_request`, `bad_signature`, `replayed_request`. |

Each vector is verified with a fresh, empty replay store.

## Coverage

| Vectors | Case | Verdict |
|---|---|---|
| `{sr,ed}25519-post-json` | POST, JSON body, query string | accept |
| `{sr,ed}25519-get-empty-body-encoded-target` | no body; `%20`, `%2F`, `%41` and `+` kept as sent | accept |
| `{sr,ed}25519-binary-body` | all 256 byte values, then invalid UTF-8 | accept |
| `{sr,ed}25519-lowercase-method` | `patch`, signed and received lowercase | accept |
| `{sr,ed}25519-bytes-wrapped-signature` | a signature over `<Bytes>payload</Bytes>`; btauth/1 never accepts the wrapped form | `bad_signature` |
| `{sr,ed}25519-wrong-hotkey` | `X-Bittensor-Hotkey` names //Charlie, //Alice signed | `bad_signature` |
| `{sr,ed}25519-bad-signature` | first signature byte flipped | `bad_signature` |
| `nonce-at-max-age`, `nonce-at-max-skew` | exactly 10 s old, exactly 2 s ahead | accept |
| `nonce-expired`, `nonce-future` | 1 ns past either limit | `stale_request` |
| `wrong-receiver` | signed for //Charlie, the service is //Bob | `wrong_receiver` |
| `strict-duplicate-header` | `X-Bittensor-Signature` sent twice | `malformed_auth` |
| `strict-0x0X-signature-prefix` | `0x0X` + 128 hex digits | `malformed_auth` |
| `strict-empty-version` | `X-Bittensor-Version` present but empty | `malformed_auth` |
| `strict-absolute-form-target` | received as `http://host/path?q`, signed as `/path?q` | accept |

The four `strict-*` cases are the stricter behaviors adopted on 2026-12-10
when the Ditto backend moved to gamma-go's verifier (backend#5709).

## Regenerating

The expected verdicts are written in the generator; it does not run a
verifier. Regenerate after changing a case, then run both test suites:

```sh
npm i --prefix /tmp/btauth-gen @polkadot/keyring@14.0.3 @polkadot/util@14.0.3 @polkadot/util-crypto@14.0.3
POLKADOT_FROM=/tmp/btauth-gen node scripts/btauth-conformance-vectors.mjs > testdata/btauth/v1/vectors.json
go test ./btauth -run TestConformanceVectors
```

Pin the library versions to the ones ditto-cli ships. Regenerating replaces
every sr25519 signature (they are randomized); the ed25519 ones stay the same.
Any change to the file changes its sha256, so ditto-cli must copy the new file
and update its recorded commit and hash in the same change.
