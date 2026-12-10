package btauth

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/omniaura/gamma-go/keys"
	"github.com/omniaura/gamma-go/ss58"
)

// conformanceFile holds the cross-language btauth/1 vectors that ditto-cli's
// TypeScript signer also tests against (it keeps a hash-pinned copy). See
// testdata/btauth/v1/README.md.
const conformanceFile = "../testdata/btauth/v1/vectors.json"

type conformance struct {
	Generator json.RawMessage `json:"generator"`
	Format    string          `json:"format"`
	Protocol  string          `json:"protocol"`
	Verifier  struct {
		NowNs         string   `json:"nowNs"`
		Receivers     []string `json:"receivers"`
		MaxAgeMs      int64    `json:"maxAgeMs"`
		AllowedSkewMs int64    `json:"allowedSkewMs"`
	} `json:"verifier"`
	Keys []struct {
		Name   string `json:"name"`
		URI    string `json:"uri"`
		Scheme string `json:"scheme"`
		SS58   string `json:"ss58"`
	} `json:"keys"`
	Vectors []conformanceVector `json:"vectors"`
}

type conformanceVector struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Sign        struct {
		Headers       map[string]string `json:"headers"`
		Key           string            `json:"key"`
		Method        string            `json:"method"`
		URL           string            `json:"url"`
		Target        string            `json:"target"`
		BodyHex       string            `json:"bodyHex"`
		Nonce         string            `json:"nonce"`
		Receiver      string            `json:"receiver"`
		BodySHA256    string            `json:"bodySha256"`
		Payload       string            `json:"payload"`
		Signature     string            `json:"signature"`
		Deterministic bool              `json:"deterministic"`
	} `json:"sign"`
	Verify struct {
		Method  string      `json:"method"`
		Target  string      `json:"target"`
		BodyHex string      `json:"bodyHex"`
		Headers [][2]string `json:"headers"`
		Expect  struct {
			Result string `json:"result"`
			Kind   Kind   `json:"kind"`
		} `json:"expect"`
	} `json:"verify"`
}

func loadConformance(t *testing.T) *conformance {
	t.Helper()
	raw, err := os.ReadFile(conformanceFile)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c conformance
	if err := dec.Decode(&c); err != nil {
		t.Fatal(err)
	}
	if c.Format != "btauth-conformance-vectors/1" || c.Protocol != PayloadTag {
		t.Fatalf("format %q protocol %q", c.Format, c.Protocol)
	}
	return &c
}

// TestConformanceVectors checks, for every shared vector, that Go builds the
// exact payload bytes, signs with the exact header set (and, for ed25519,
// the exact signature), accepts the recorded polkadot signature, and gives
// the received request exactly the expected verdict through the same path a
// server takes (RequestTarget, then every verification step).
func TestConformanceVectors(t *testing.T) {
	t.Parallel()
	c := loadConformance(t)
	if c.Verifier.MaxAgeMs != DefaultMaxAge.Milliseconds() || c.Verifier.AllowedSkewMs != DefaultAllowedSkew.Milliseconds() {
		t.Fatalf("vector window %d/%d ms, defaults %v/%v", c.Verifier.MaxAgeMs, c.Verifier.AllowedSkewMs, DefaultMaxAge, DefaultAllowedSkew)
	}
	nowNs, err := strconv.ParseInt(c.Verifier.NowNs, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Unix(0, nowNs) }
	var receivers []ss58.PublicKey
	for _, r := range c.Verifier.Receivers {
		receivers = append(receivers, ss58.MustDecode(r))
	}

	signers := map[string]keys.Signer{}
	for _, k := range c.Keys {
		s := signer(t, keys.Scheme(k.Scheme), k.URI)
		if s.Address() != k.SS58 {
			t.Fatalf("%s: Go derives %s, vectors say %s", k.Name, s.Address(), k.SS58)
		}
		signers[k.Name] = s
	}

	outcomes := map[string]int{}
	for _, v := range c.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			sg := v.Sign
			s, ok := signers[sg.Key]
			if !ok {
				t.Fatalf("unknown key %q", sg.Key)
			}
			scheme := s.Scheme()
			body := mustHex(t, sg.BodyHex)

			// Payload construction.
			if got := BodyHash(body); got != sg.BodySHA256 {
				t.Errorf("body hash %s, want %s", got, sg.BodySHA256)
			}
			u, err := url.Parse(sg.URL)
			if err != nil {
				t.Fatal(err)
			}
			if got := u.RequestURI(); got != sg.Target {
				t.Errorf("target of %s is %q, want %q", sg.URL, got, sg.Target)
			}
			payload := Payload(scheme, sg.Method, sg.Target, sg.BodySHA256, sg.Nonce, s.Address(), sg.Receiver)
			if string(payload) != sg.Payload {
				t.Errorf("payload\n%q\nwant\n%q", payload, sg.Payload)
			}

			// Signing: the same header set, and the same signature where it
			// is deterministic.
			nonce, err := strconv.ParseInt(sg.Nonce, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			h, err := Sign(s, Input{Method: sg.Method, Target: sg.Target, Body: body, Receiver: sg.Receiver, Nonce: nonce})
			if err != nil {
				t.Fatal(err)
			}
			if len(h) != len(sg.Headers) {
				t.Errorf("Sign set %d headers %v, want %d", len(h), h, len(sg.Headers))
			}
			for name, want := range sg.Headers {
				got := h.Values(name)
				if len(got) != 1 {
					t.Errorf("Sign set %s %d times", name, len(got))
					continue
				}
				if name == HeaderSignature && !sg.Deterministic {
					if !keys.Verify(scheme, s.PublicKey(), payload, mustSig(t, got[0])) {
						t.Errorf("Go's own %s signature does not verify", scheme)
					}
					continue
				}
				if got[0] != want {
					t.Errorf("Sign %s = %q, want %q", name, got[0], want)
				}
			}
			if sg.Deterministic != (scheme == keys.Ed25519) {
				t.Errorf("deterministic=%v for %s", sg.Deterministic, scheme)
			}
			// The recorded signature (polkadot's, as ditto-cli makes it)
			// verifies over the payload.
			if !keys.Verify(scheme, s.PublicKey(), []byte(sg.Payload), mustSig(t, sg.Signature)) {
				t.Errorf("recorded %s signature does not verify", scheme)
			}

			// Verification of the request as received.
			rv := v.Verify
			got := verifyConformance(t, rv.Method, rv.Target, mustHex(t, rv.BodyHex), rv.Headers, receivers, now)
			want := "accept"
			if rv.Expect.Result == "refuse" {
				want = "refuse:" + string(rv.Expect.Kind)
			} else if rv.Expect.Result != "accept" {
				t.Fatalf("expect.result %q", rv.Expect.Result)
			}
			if got != want {
				t.Errorf("verifier: %s, want %s", got, want)
			}
			outcomes[want]++
		})
	}

	// The file must keep covering every verdict a vector can carry.
	for _, want := range []string{"accept", "refuse:" + string(KindMalformed), "refuse:" + string(KindWrongReceiver), "refuse:" + string(KindStale), "refuse:" + string(KindBadSignature)} {
		if outcomes[want] == 0 {
			t.Errorf("no vector expects %s", want)
		}
	}
	if total := len(c.Vectors); total < 23 {
		t.Errorf("only %d vectors", total)
	}
}

// verifyConformance runs a received request through RequestTarget and
// VerifyHTTP (the Middleware path) and through Verify, and returns their
// shared verdict.
func verifyConformance(t *testing.T, method, target string, body []byte, headers [][2]string, receivers []ss58.PublicKey, now func() time.Time) string {
	t.Helper()
	verdict := func(c *Caller, err error) string {
		if err == nil && c != nil {
			return "accept"
		}
		if k := KindOf(err); k != "" {
			return "refuse:" + string(k)
		}
		return "error:" + err.Error()
	}
	newVerifier := func() *Verifier {
		return &Verifier{Receivers: receivers, Store: &MemoryNonceStore{Now: now}, Now: now}
	}
	r := httptest.NewRequest(method, target, bytes.NewReader(body))
	r.Header = http.Header{}
	for _, kv := range headers {
		r.Header.Add(kv[0], kv[1])
	}
	c1, _, err1 := VerifyHTTP(context.Background(), newVerifier(), r, 0)
	viaHTTP := verdict(c1, err1)
	c2, err2 := newVerifier().Verify(context.Background(), Request{Header: r.Header, Method: method, Target: RequestTarget(r), Body: body})
	if viaVerify := verdict(c2, err2); viaVerify != viaHTTP {
		t.Errorf("VerifyHTTP says %s, Verify says %s", viaHTTP, viaVerify)
	}
	return viaHTTP
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustSig(t *testing.T, s string) []byte {
	t.Helper()
	sig, err := parseSignature(s)
	if err != nil {
		t.Fatalf("signature %q: %v", s, err)
	}
	return sig
}
