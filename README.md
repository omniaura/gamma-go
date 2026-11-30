# gamma-go

Go library for Bittensor **chain gamma** and **btauth/1** hotkey-signed HTTP
requests. It implements what a subnet service needs to pass the
[Gamma Integration Standard V1.3](https://gist.github.com/mcjkula/a10336ddc42efad8e344175049b35074),
and what a client or agent needs to pay one:

> A user funds a hotkey, spends gamma at your service, and then uses your
> service with that hotkey alone. The hotkey *is* the account.

| Package | What it does |
| --- | --- |
| [`btauth`](btauth) | btauth/1 signer, verifier (shape → receiver → freshness → signature → replay), `NonceStore` + in-memory store, `net/http` middleware, signing `http.RoundTripper` |
| [`chain`](chain) | Substrate JSON-RPC reads with multi-URL fallback: finalized head, `GammaSpent` (one total or paged by service), `Services`, `SubnetGammaEnabled`, `RegisteredSubnetCounter`, gamma deposits, mint quotes, the TAO/USD price |
| [`credit`](credit) | exactly-once crediting of `GammaSpent` growth at finalized blocks, re-registration safe; cumulative token math |
| [`services`](services) | the V1.3 services document, balance response and 402 body, with validation and handlers |
| [`keys`](keys) | sr25519 (substrate context) and ed25519 signers and verification; dev URIs like `//Alice`; unencrypted btcli keyfiles |
| [`ss58`](ss58) | SS58 address encoding |

No metadata download, no SCALE codec dependency, no websocket: every storage
key is built from pallet and item names and pinned against real Finney
storage (block 9,613,436, runtime spec 497). Dependencies: `go-schnorrkel`,
`x/crypto`, `xxhash`, `base58`.

```sh
go get github.com/omniaura/gamma-go
```

## Service quick start: verify and credit

```go
hotkey := ss58.MustDecode("5...your service hotkey")
rpc, _ := chain.New(chain.FinneyEntrypoint, chain.FinneyArchive)

// 1. Credit spends: read GammaSpent at finalized blocks, credit the growth
//    once per (netuid, RegisteredSubnetCounter, service, hotkey).
ledger := &credit.MemoryStore{} // implement credit.Store over your database
scanner := &credit.Scanner{Chain: rpc, Store: ledger, Netuid: 53, Services: []ss58.PublicKey{hotkey}}
go func() {
	for range time.Tick(12 * time.Second) {
		if _, err := scanner.Scan(ctx); err != nil { // reads at the finalized head only
			log.Print(err) // the next scan picks up where this one stopped
		}
	}
}()

// 2. Accept btauth/1: receiver = your service hotkey.
verifier := &btauth.Verifier{
	Receivers: []ss58.PublicKey{hotkey},
	Store:     &btauth.MemoryNonceStore{}, // shared storage when you run more than one process
}
paid := btauth.Middleware(verifier, btauth.MiddlewareOptions{})

mux.Handle("POST /v1/chat/completions", paid(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	caller, _ := btauth.CallerFrom(r.Context()) // the paying hotkey; no API key, no sign-up
	if !ledger.Charge(caller.Hotkey, priceUnits) {
		services.WritePaymentRequired(w, services.PaymentRequired{}) // 402 insufficient_balance, do no work
		return
	}
	// ... serve the paid product
})))

// 3. Publish the services document (set_service points at it) and the balance endpoint.
mux.Handle("GET /services.json", services.Handler(&services.Document{
	Name: "...", Description: "...",
	Publishers: []services.Publisher{{Netuid: 53, Hotkey: hotkey.String()}},
	Services:   []services.Service{{Type: "openapi", Endpoint: "https://api.example.com/openapi.json"}},
	Payments:   []services.Payment{{Type: "gamma", Signature: "btauth/1", Balance: "https://api.example.com/gamma/balance"}},
	Pricing:    "https://api.example.com/pricing.json",
}))
mux.Handle("GET /gamma/balance", services.BalanceHandler(func(ctx context.Context, k ss58.PublicKey) (uint64, uint64, error) {
	credited, remaining := ledger.Balance(k)
	return credited, remaining, nil // unknown hotkey: zeros, never 404
}))
```

A runnable version is in [`examples/service`](examples/service).

### What the verifier guarantees

- **Order.** Shape, then receiver, then freshness (10 s back, 2 s ahead), then
  signature, then replay. Nothing per-hotkey is touched until receiver and
  freshness pass: the optional `TrustedScheme` lookup runs after them, the
  replay store only after the signature verifies, and the middleware reads
  the body only after the header checks.
- **No scheme oracle.** A header scheme that conflicts with the pinned one is
  refused with exactly the message of a bad signature.
- **Exact bytes.** The payload is rebuilt from the received method, the raw
  request target (`r.RequestURI`, percent-encoded as sent) and the raw body;
  signatures are verified over exactly that, never a `<Bytes>` wrapper, under
  the header's scheme only.
- **Safe errors.** Refusals are `*btauth.Error` with a `Kind` matching the
  Python SDK's `AuthError` subclasses and a message safe for the caller
  (401). Store and lookup failures wrap `btauth.ErrUnavailable` (503).
- Unbound requests (no receiver) and hashed, ML-DSA and Falcon hotkeys are
  refused.

For more than one process, implement `btauth.NonceStore` over shared
storage: `INSERT ... ON CONFLICT DO NOTHING` on `(hotkey, nonce)`, or Redis
`SET key 1 NX PXAT <expiresAt>`. For crediting, implement `credit.Store` with
a compare-and-set on the credited total (`credit.Key.PaymentID` is a ready
idempotency key).

## Client quick start: sign

```go
signer, _ := keys.FromKeyfile(keys.Sr25519, os.ExpandEnv("$HOME/.bittensor/wallets/w/hotkeys/h"))
// or keys.FromURI(keys.Sr25519, "//Alice") for a public dev key in tests

client := btauth.Client(signer, serviceHotkeySS58) // signs every request, fresh nonce each time
rsp, err := client.Post("https://api.example.com/v1/chat/completions", "application/json", body)
```

`btauth.Sign` returns the six `X-Bittensor-*` headers for one attempt if you
build requests yourself, and `btauth.SignRequest` signs an `*http.Request` in
place. Retry at the application level: a connection-level resend reuses the
nonce and is refused as a replay.

[`examples/client`](examples/client) starts from a netuid alone, the way the
standard's acceptance test does: it reads the published service URLs from
chain, fetches and validates each services document, shows the hotkey's
balance and sends a signed request. Minting and `spend_gamma` are chain
transactions (`btcli gamma spend ...`) and are out of scope here.

## Chain reads

```go
head, _ := rpc.FinalizedHead(ctx)
total, _ := rpc.GammaSpent(ctx, 53, service, hotkey, head.Hash) // units: 10^9 per gamma, 1 gamma = 1 USD
_ = rpc.GammaSpentPages(ctx, 53, service, head.Hash, "", func(p chain.GammaSpentPage) error { ...; return nil })
svcs, _ := rpc.Services(ctx, 53, head.Hash)            // every published (hotkey, URL)
on, _ := rpc.SubnetGammaEnabled(ctx, 53, head.Hash)
q, _ := rpc.QuoteMintGamma(ctx, 53, chain.RaoPerTAO, head.Hash)
price, _, _ := rpc.TaoUsdPrice(ctx, head.Hash)          // price.AcceptedAt(head.Number), price.Fresh(head.Number)
```

Every read takes a block hash, so one scan reads one consistent state.
`chain.New` takes several RPC URLs and falls back across them on transport,
HTTP or JSON-RPC errors (for example a pruned node answering `State already
discarded`).

## Test vectors

- The btauth/1 golden vectors from the subtensor
  [Signed requests](https://github.com/RaoFoundation/subtensor/blob/main/docs/guides/signed-requests.mdx)
  guide: the exact sr25519 payload and the exact ed25519 `//Alice` signature.
- Vectors signed by `@polkadot/keyring` 13.5.9
  ([`scripts/polkadot-vectors.mjs`](scripts/polkadot-vectors.mjs)): Go verifies
  polkadot's sr25519 signatures and reproduces its ed25519 ones byte for byte.
- Finney storage at block 9,613,436 ([`scripts/fetch_golden.py`](scripts/fetch_golden.py),
  which builds keys with its own xxh64/blake2b): `GammaSpent`, `Services`,
  `SubnetGammaEnabled`, `TaoUsdPrice`, a deposit and mint quotes.

All keys in this repository are the public Substrate development keys.

## Development

```sh
go vet ./...
go test -race ./...
```

## License

[Apache License 2.0](LICENSE).
