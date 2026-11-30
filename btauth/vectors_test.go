package btauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omniaura/gamma-go/keys"
	"github.com/omniaura/gamma-go/ss58"
)

// testdata/polkadot-vectors.json was produced by scripts/polkadot-vectors.mjs
// with @polkadot/keyring 13.5.9, an independent implementation. Go must
// build the same payload bytes, verify polkadot's signatures (sr25519 ones
// are randomized, so this is the cross-implementation check), and
// reproduce its deterministic ed25519 signatures exactly.
type polkadotVectors struct {
	Receiver string `json:"receiver"`
	Vectors  []struct {
		Name       string `json:"name"`
		Method     string `json:"method"`
		Target     string `json:"target"`
		Body       string `json:"body"`
		Nonce      string `json:"nonce"`
		Scheme     string `json:"scheme"`
		Sender     string `json:"sender"`
		BodySHA256 string `json:"bodySha256"`
		Payload    string `json:"payload"`
		Signature  string `json:"signature"`
	} `json:"vectors"`
}

func TestPolkadotVectors(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/polkadot-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var pv polkadotVectors
	if err := json.Unmarshal(raw, &pv); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, v := range pv.Vectors {
		scheme := keys.Scheme(v.Scheme)
		if got := BodyHash([]byte(v.Body)); got != v.BodySHA256 {
			t.Errorf("%s/%s body hash %s", v.Scheme, v.Name, got)
		}
		if got := string(Payload(scheme, v.Method, v.Target, v.BodySHA256, v.Nonce, v.Sender, pv.Receiver)); got != v.Payload {
			t.Errorf("%s/%s payload\n%q\nwant\n%q", v.Scheme, v.Name, got, v.Payload)
		}
		n, _ := strconv.ParseInt(v.Nonce, 10, 64)
		h := http.Header{}
		h.Set(HeaderVersion, "1")
		h.Set(HeaderHotkey, v.Sender)
		h.Set(HeaderReceiver, pv.Receiver)
		h.Set(HeaderNonce, v.Nonce)
		h.Set(HeaderSignature, v.Signature)
		if scheme == keys.Ed25519 {
			h.Set(HeaderCrypto, "ed25519")
		}
		now := func() time.Time { return time.Unix(0, n) }
		ver := &Verifier{Receivers: []ss58.PublicKey{ss58.MustDecode(pv.Receiver)}, Store: &MemoryNonceStore{Now: now}, Now: now}
		if _, err := ver.Verify(context.Background(), Request{Header: h, Method: v.Method, Target: v.Target, Body: []byte(v.Body)}); err != nil {
			t.Errorf("%s/%s: polkadot signature refused: %v", v.Scheme, v.Name, err)
		}
		alice := signer(t, scheme, "//Alice")
		if alice.Address() != v.Sender {
			t.Errorf("%s //Alice = %s, polkadot %s", v.Scheme, alice.Address(), v.Sender)
		}
		if scheme == keys.Ed25519 {
			got, err := Sign(alice, Input{Method: v.Method, Target: v.Target, Body: []byte(v.Body), Receiver: pv.Receiver, Nonce: n})
			if err != nil || got.Get(HeaderSignature) != v.Signature {
				t.Errorf("%s: Go ed25519 signature %s, polkadot %s (%v)", v.Name, got.Get(HeaderSignature), v.Signature, err)
			}
		}
		checked++
	}
	if checked != 6 {
		t.Fatalf("checked %d vectors, want 6", checked)
	}
}

// Middleware keeps the same order as Verify: an unbound, stale or
// malformed request never reaches TrustedScheme or the store, and the body
// is not read for it.
func TestMiddlewareReachesStateOnlyInOrder(t *testing.T) {
	t.Parallel()
	var lookups atomic.Int32
	store := &countingStore{}
	v := &Verifier{
		Receivers: []ss58.PublicKey{ss58.MustDecode(bobSr)},
		Store:     store,
		Now:       goldenNow,
		TrustedScheme: func(context.Context, ss58.PublicKey) (keys.Scheme, bool, error) {
			lookups.Add(1)
			return "", false, nil
		},
	}
	h := Middleware(v, MiddlewareOptions{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	send := func(mutate func(http.Header)) int {
		r := httptest.NewRequest(http.MethodPost, goldenTarget, &countingReader{r: strings.NewReader(goldenBody)})
		for k, vs := range goldenHeaders() {
			r.Header[k] = vs
		}
		mutate(r.Header)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}
	readsBefore := bodyReads.Load()
	for _, mutate := range []func(http.Header){
		func(h http.Header) { h.Set(HeaderReceiver, aliceSr) },
		func(h http.Header) { h.Set(HeaderNonce, "1752076700000000000") }, // 100 s old
		func(h http.Header) { h.Del(HeaderSignature) },
	} {
		if code := send(mutate); code != http.StatusUnauthorized {
			t.Fatalf("code %d", code)
		}
	}
	if lookups.Load() != 0 || store.calls.Load() != 0 || bodyReads.Load() != readsBefore {
		t.Fatalf("lookups=%d store=%d body reads=%d", lookups.Load(), store.calls.Load(), bodyReads.Load()-readsBefore)
	}
	if code := send(func(http.Header) {}); code != http.StatusOK || lookups.Load() != 1 || store.calls.Load() != 1 {
		t.Fatalf("golden: code %d lookups %d store %d", code, lookups.Load(), store.calls.Load())
	}
}

var bodyReads atomic.Int32

type countingReader struct{ r *strings.Reader }

func (c *countingReader) Read(p []byte) (int, error) {
	bodyReads.Add(1)
	return c.r.Read(p)
}
