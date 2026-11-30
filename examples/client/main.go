// Command client calls a gamma-accepting service as an agent would,
// starting from the netuid alone: it reads the service URLs published on
// chain, fetches and validates each services document, shows the hotkey's
// balance, and optionally sends one btauth/1-signed request.
//
//	go run ./examples/client -netuid 53 -uri //Alice
//	go run ./examples/client -netuid 53 -keyfile ~/.bittensor/wallets/w/hotkeys/h -post https://api.example.com/v1/echo -body '{}'
//
// //Alice is a public development key: never fund it. Spending gamma is a
// chain transaction (btcli gamma spend ...), outside this library.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/omniaura/gamma-go/btauth"
	"github.com/omniaura/gamma-go/chain"
	"github.com/omniaura/gamma-go/keys"
	"github.com/omniaura/gamma-go/services"
)

func main() {
	netuid := flag.Uint("netuid", 0, "subnet whose services to use")
	uri := flag.String("uri", "", "secret URI of the paying hotkey (//Alice is a public dev key)")
	keyfile := flag.String("keyfile", "", "unencrypted btcli hotkey file, instead of -uri")
	scheme := flag.String("scheme", "sr25519", "sr25519 or ed25519")
	post := flag.String("post", "", "paid URL to POST to, signed with btauth/1")
	body := flag.String("body", "{}", "request body for -post")
	flag.Parse()
	if *netuid == 0 || *netuid > 65535 {
		log.Fatal("set -netuid")
	}
	sch, err := keys.ParseScheme(*scheme)
	if err != nil {
		log.Fatal(err)
	}
	var signer keys.Signer
	switch {
	case *keyfile != "":
		signer, err = keys.FromKeyfile(sch, *keyfile)
	case *uri != "":
		signer, err = keys.FromURI(sch, *uri)
	default:
		log.Fatal("set -uri or -keyfile")
	}
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	rpc, err := chain.New(chain.FinneyEntrypoint, chain.FinneyArchive)
	if err != nil {
		log.Fatal(err)
	}
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		log.Fatal(err)
	}
	published, err := rpc.Services(ctx, uint16(*netuid), head.Hash)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("netuid %d at #%d: %d published service(s); paying hotkey %s (%s)\n", *netuid, head.Number, len(published), signer.Address(), signer.Scheme())
	receiver := ""
	for _, svc := range published {
		fmt.Printf("\n%s -> %s\n", svc.Hotkey, svc.URL)
		doc, err := fetchDocument(ctx, svc.URL)
		if err != nil {
			fmt.Println("  document:", err)
			continue
		}
		if err := doc.ValidateFor(uint16(*netuid), svc.Hotkey); err != nil {
			fmt.Println("  not V1.3 conformant:", err)
		}
		pay, ok := doc.GammaPayment()
		if !ok {
			continue
		}
		// Sign -post for the service it is addressed to: one whose services
		// document, balance URL or listed endpoint is on the same host.
		if *post != "" && servesHost(*post, doc, pay, svc.URL) {
			if receiver != "" && receiver != svc.Hotkey.String() {
				log.Fatalf("more than one gamma service is published for the -post host: %s and %s", receiver, svc.Hotkey)
			}
			receiver = svc.Hotkey.String()
		}
		var bal services.Balance
		if err := getJSON(ctx, pay.Balance+"?hotkey="+url.QueryEscape(signer.Address()), &bal); err != nil {
			fmt.Println("  balance:", err)
			continue
		}
		fmt.Printf("  balance: credited %s, used %s, remaining %s USD\n", bal.CreditedUSD, bal.UsedUSD, bal.RemainingUSD)
	}
	if *post == "" {
		return
	}
	if receiver == "" {
		log.Fatal("no published service with a gamma payment entry on the -post host to sign for")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, *post, bytes.NewReader([]byte(*body)))
	if err != nil {
		log.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	rsp, err := btauth.Client(signer, receiver).Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = rsp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(rsp.Body, 1<<16))
	if err != nil {
		log.Fatalf("POST %s -> %d: reading the body: %v", *post, rsp.StatusCode, err)
	}
	fmt.Printf("\nPOST %s -> %d\n%s\n", *post, rsp.StatusCode, out)
}

// servesHost reports whether target is on the host (and port) of the
// services document, its gamma balance URL or one of its endpoints.
func servesHost(target string, doc *services.Document, pay services.Payment, docURL string) bool {
	t, err := url.Parse(target)
	if err != nil || t.Host == "" {
		return false
	}
	candidates := []string{docURL, pay.Balance}
	for _, e := range doc.Services {
		candidates = append(candidates, e.Endpoint)
	}
	for _, c := range candidates {
		if u, err := url.Parse(c); err == nil && strings.EqualFold(u.Host, t.Host) {
			return true
		}
	}
	return false
}

func fetchDocument(ctx context.Context, u string) (*services.Document, error) {
	var raw json.RawMessage
	if err := getJSON(ctx, u, &raw); err != nil {
		return nil, err
	}
	return services.Parse(raw)
}

func getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	rsp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = rsp.Body.Close() }()
	if rsp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d", u, rsp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(rsp.Body, 1<<20)).Decode(v)
}
