// Command service is a minimal gamma-accepting service: it credits
// GammaSpent growth at finalized blocks to hotkey accounts, publishes a
// services document and a balance endpoint, and charges btauth/1-signed
// requests in USD, answering 402 at zero.
//
// It keeps its ledger in memory, so restart it and it re-credits from zero;
// a real service keeps credit.Store and btauth.NonceStore in a database.
//
//	go run ./examples/service -netuid 53 -hotkey <your service hotkey ss58> -public https://api.example.com
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/omniaura/gamma-go/btauth"
	"github.com/omniaura/gamma-go/chain"
	"github.com/omniaura/gamma-go/credit"
	"github.com/omniaura/gamma-go/services"
	"github.com/omniaura/gamma-go/ss58"
)

// priceUnits is what one request costs: $0.01 (10^9 units per USD).
const priceUnits = 10_000_000

func main() {
	netuid := flag.Uint("netuid", 0, "subnet the service is published on")
	hotkeyFlag := flag.String("hotkey", "", "service hotkey (SS58), the btauth/1 receiver")
	public := flag.String("public", "http://localhost:8080", "public base URL")
	listen := flag.String("listen", ":8080", "listen address")
	flag.Parse()
	hotkey, _, err := ss58.Decode(*hotkeyFlag)
	if err != nil || *netuid == 0 || *netuid > 65535 {
		log.Fatal("set -netuid and -hotkey (SS58)")
	}

	rpc, err := chain.New(chain.FinneyEntrypoint, chain.FinneyArchive)
	if err != nil {
		log.Fatal(err)
	}
	ledger := &credit.MemoryStore{}
	scanner := &credit.Scanner{Chain: rpc, Store: ledger, Netuid: uint16(*netuid), Services: []ss58.PublicKey{hotkey}}
	go func() {
		for ; ; time.Sleep(12 * time.Second) { // one block
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			res, err := scanner.Scan(ctx)
			cancel()
			if err != nil {
				log.Printf("scan at #%d: %v", res.Head.Number, err)
				continue
			}
			if res.Credits > 0 {
				log.Printf("credited %d spends, %s USD, at #%d", res.Credits, services.FormatUSD(res.Units), res.Head.Number)
			}
		}
	}()

	doc := &services.Document{
		Name:        "Echo",
		Description: "Echoes your JSON for $0.01 per request. Spend gamma at the publisher hotkey; sign requests with btauth/1.",
		Publishers:  []services.Publisher{{Netuid: uint16(*netuid), Hotkey: hotkey.String()}},
		Services:    []services.Service{{Type: services.ServiceOpenAPI, Endpoint: *public + "/openapi.json"}},
		Payments:    []services.Payment{{Type: services.PaymentTypeGamma, Signature: services.SignatureBtauth1, Balance: *public + "/gamma/balance"}},
		Pricing:     *public + "/pricing.json",
	}
	if err := doc.Validate(); err != nil {
		log.Fatal(err)
	}

	verifier := &btauth.Verifier{Receivers: []ss58.PublicKey{hotkey}, Store: &btauth.MemoryNonceStore{}}
	paid := btauth.Middleware(verifier, btauth.MiddlewareOptions{MaxBodyBytes: 1 << 20})

	mux := http.NewServeMux()
	mux.Handle("GET /services.json", services.Handler(doc))
	mux.Handle("GET /gamma/balance", services.BalanceHandler(func(_ context.Context, k ss58.PublicKey) (uint64, uint64, error) {
		c, r := ledger.Balance(k)
		return c, r, nil
	}))
	mux.HandleFunc("GET /pricing.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"currency": "USD", "routes": map[string]string{"POST /v1/echo": "0.01"}})
	})
	mux.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"openapi": "3.1.0",
			"info":    map[string]string{"title": "Echo", "version": "1"},
			"paths": map[string]any{"/v1/echo": map[string]any{"post": map[string]any{
				"summary": "Echo the body. $0.01. btauth/1 signed by the paying hotkey.",
			}}},
		})
	})
	mux.Handle("POST /v1/echo", paid(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller, _ := btauth.CallerFrom(r.Context())
		if !ledger.Charge(caller.Hotkey, priceUnits) {
			_, remaining := ledger.Balance(caller.Hotkey)
			services.WritePaymentRequired(w, services.PaymentRequired{
				RemainingUSD: services.FormatUSD(remaining), RequiredUSD: services.FormatUSD(priceUnits), Balance: *public + "/gamma/balance",
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"from":"` + caller.HotkeySS58 + `"}`))
	})))

	log.Printf("serving %s as %s on netuid %d", *listen, hotkey, *netuid)
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
