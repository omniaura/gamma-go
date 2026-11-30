package btauth

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omniaura/gamma-go/keys"
	"github.com/omniaura/gamma-go/ss58"
)

// Golden vectors from the subtensor "Signed requests" guide. Keys are the
// public Substrate dev keys only.
const (
	aliceEd      = "5FA9nQDVg267DEd8m1ZypXLBnvN7SFxYwV7ndqSYGiN9TTpu"
	aliceSr      = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
	bobSr        = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
	goldenNonce  = "1752076800000000000"
	goldenBody   = `{"prompt": "hello"}`
	goldenTarget = "/generate?stream=false"
	goldenHash   = "341c57448e531310fbbe83f44cea2a5e838bd9e8a6b82b269f01d0dbbc23c3cc"
	goldenEdSig  = "0x1a6b631988bf1f7ea093ab9d5acf61f05c316d0b0e428b24b487b75a5f6ee0e1a56a26918fdf871b6cf09437e6588023a4ce423cf622621b2a7feee17612f704"
)

func goldenNow() time.Time { n, _ := strconv.ParseInt(goldenNonce, 10, 64); return time.Unix(0, n) }

func goldenPayload(scheme, sender string) string {
	return "btauth/1\n" + scheme + "\nPOST\n/generate?stream=false\n" + goldenHash + "\n" + goldenNonce + "\n" + sender + "\n" + bobSr
}

func goldenHeaders() http.Header {
	h := http.Header{}
	h.Set(HeaderVersion, "1")
	h.Set(HeaderHotkey, aliceEd)
	h.Set(HeaderReceiver, bobSr)
	h.Set(HeaderNonce, goldenNonce)
	h.Set(HeaderCrypto, "ed25519")
	h.Set(HeaderSignature, goldenEdSig)
	return h
}

func signer(t *testing.T, scheme keys.Scheme, uri string) keys.Signer {
	t.Helper()
	s, err := keys.FromURI(scheme, uri)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func verifier(now func() time.Time) *Verifier {
	return &Verifier{Receivers: []ss58.PublicKey{ss58.MustDecode(bobSr)}, Store: &MemoryNonceStore{Now: now}, Now: now}
}

func goldenRequest() Request {
	return Request{Header: goldenHeaders(), Method: "POST", Target: goldenTarget, Body: []byte(goldenBody)}
}

func TestGoldenPayloadAndBodyHash(t *testing.T) {
	t.Parallel()
	if got := BodyHash([]byte(goldenBody)); got != goldenHash {
		t.Fatalf("body hash = %s", got)
	}
	if got := string(Payload(keys.Sr25519, "post", goldenTarget, goldenHash, goldenNonce, aliceSr, bobSr)); got != goldenPayload("sr25519", aliceSr) {
		t.Fatalf("payload =\n%q\nwant\n%q", got, goldenPayload("sr25519", aliceSr))
	}
	if BodyHash(nil) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal("empty body hash")
	}
}

// The ed25519 vector is deterministic: signing it must give exactly the
// pinned bytes and headers.
func TestSignReproducesEd25519GoldenVector(t *testing.T) {
	t.Parallel()
	alice := signer(t, keys.Ed25519, "//Alice")
	nonce, _ := strconv.ParseInt(goldenNonce, 10, 64)
	h, err := Sign(alice, Input{Method: "POST", Target: goldenTarget, Body: []byte(goldenBody), Receiver: bobSr, Nonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	want := goldenHeaders()
	if len(h) != len(want) {
		t.Fatalf("headers = %v", h)
	}
	for k := range want {
		if h.Get(k) != want.Get(k) {
			t.Errorf("%s = %q, want %q", k, h.Get(k), want.Get(k))
		}
	}
	// Over the raw payload, never a <Bytes>-wrapped one.
	sig, _ := hex.DecodeString(goldenEdSig[2:])
	if !keys.Verify(keys.Ed25519, alice.PublicKey(), []byte(goldenPayload("ed25519", aliceEd)), sig) {
		t.Fatal("golden signature is not over the raw payload")
	}
}

// sr25519 is randomized: sign the golden payload, check it verifies, and
// that the sr25519 headers omit X-Bittensor-Crypto.
func TestSr25519GoldenPayloadRoundTrip(t *testing.T) {
	t.Parallel()
	alice := signer(t, keys.Sr25519, "//Alice")
	if alice.Address() != aliceSr {
		t.Fatalf("//Alice = %s", alice.Address())
	}
	nonce, _ := strconv.ParseInt(goldenNonce, 10, 64)
	h, err := Sign(alice, Input{Method: "post", Target: goldenTarget, Body: []byte(goldenBody), Receiver: bobSr, Nonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := h[HeaderCrypto]; ok {
		t.Fatal("sr25519 must omit X-Bittensor-Crypto")
	}
	sig, _ := hex.DecodeString(h.Get(HeaderSignature)[2:])
	if !keys.Verify(keys.Sr25519, alice.PublicKey(), []byte(goldenPayload("sr25519", aliceSr)), sig) {
		t.Fatal("sr25519 signature does not verify over the golden payload")
	}
	caller, err := verifier(goldenNow).Verify(context.Background(), Request{Header: h, Method: "POST", Target: goldenTarget, Body: []byte(goldenBody)})
	if err != nil || caller.HotkeySS58 != aliceSr || caller.Scheme != keys.Sr25519 {
		t.Fatalf("verify = %+v, %v", caller, err)
	}
}

func TestEd25519GoldenVectorVerifiesAndEveryCoveredByteMatters(t *testing.T) {
	t.Parallel()
	caller, err := verifier(goldenNow).Verify(context.Background(), goldenRequest())
	if err != nil {
		t.Fatalf("golden vector refused: %v", err)
	}
	if caller.HotkeySS58 != aliceEd || caller.Scheme != keys.Ed25519 || !caller.SignedAt.Equal(goldenNow()) {
		t.Fatalf("caller = %+v", caller)
	}
	for name, mutate := range map[string]func(*Request){
		"body":     func(r *Request) { r.Body = []byte(`{"prompt": "hellp"}`) },
		"target":   func(r *Request) { r.Target = "/generate?stream=falsf" },
		"decoded":  func(r *Request) { r.Target = "/generate?stream=false&x=a%20b" },
		"method":   func(r *Request) { r.Method = "PUT" },
		"sig":      func(r *Request) { r.Header.Set(HeaderSignature, goldenEdSig[:len(goldenEdSig)-1]+"5") },
		"crypto":   func(r *Request) { r.Header.Del(HeaderCrypto) }, // a lying scheme never falls back
		"no body":  func(r *Request) { r.Body = nil },
		"trailing": func(r *Request) { r.Body = []byte(goldenBody + "\n") },
	} {
		r := goldenRequest()
		mutate(&r)
		if _, err := verifier(goldenNow).Verify(context.Background(), r); KindOf(err) != KindBadSignature {
			t.Errorf("%s changed: err = %v, want bad signature", name, err)
		}
	}
}

func TestNormativeRefusals(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"model":"x"}`)
	for _, scheme := range []keys.Scheme{keys.Sr25519, keys.Ed25519} {
		t.Run(string(scheme), func(t *testing.T) {
			t.Parallel()
			s := signer(t, scheme, "//Charlie")
			v := verifier(func() time.Time { return now })
			sign := func(nonce time.Time, receiver string) http.Header {
				h, err := Sign(s, Input{Method: "POST", Target: "/v1/chat/completions", Body: body, Receiver: receiver, Nonce: nonce.UnixNano()})
				if err != nil {
					t.Fatal(err)
				}
				return h
			}
			verify := func(h http.Header) error {
				_, err := v.Verify(context.Background(), Request{Header: h, Method: "POST", Target: "/v1/chat/completions", Body: body})
				return err
			}
			good := sign(now, bobSr)
			if err := verify(good); err != nil {
				t.Fatalf("valid request refused: %v", err)
			}
			if err := verify(good); KindOf(err) != KindReplayed {
				t.Fatalf("replay: %v", err)
			}
			if err := verify(sign(now.Add(-10*time.Second-1), bobSr)); KindOf(err) != KindStale {
				t.Fatalf("stale: %v", err)
			}
			if err := verify(sign(now.Add(-10*time.Second), bobSr)); err != nil {
				t.Fatalf("exactly max age refused: %v", err)
			}
			if err := verify(sign(now.Add(2*time.Second+1), bobSr)); KindOf(err) != KindStale {
				t.Fatalf("future: %v", err)
			}
			if err := verify(sign(now.Add(2*time.Second), bobSr)); err != nil {
				t.Fatalf("within skew refused: %v", err)
			}
			if err := verify(sign(now.Add(-time.Nanosecond), aliceSr)); KindOf(err) != KindWrongReceiver {
				t.Fatalf("wrong receiver: %v", err)
			}
			unbound := sign(now.Add(-2*time.Nanosecond), bobSr)
			unbound.Del(HeaderReceiver)
			if err := verify(unbound); KindOf(err) != KindWrongReceiver {
				t.Fatalf("unbound: %v", err)
			}
			unbound.Set(HeaderReceiver, "-")
			if err := verify(unbound); KindOf(err) != KindWrongReceiver {
				t.Fatalf("unbound '-': %v", err)
			}
		})
	}
}

func TestMalformedAndUnsupported(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		mutate func(http.Header)
		kind   Kind
	}{
		"no version":   {func(h http.Header) { h.Del(HeaderVersion) }, KindMalformed},
		"version":      {func(h http.Header) { h.Set(HeaderVersion, "2") }, KindMalformed},
		"two versions": {func(h http.Header) { h.Add(HeaderVersion, "1") }, KindMalformed},
		"no hotkey":    {func(h http.Header) { h.Del(HeaderHotkey) }, KindMalformed},
		"bad hotkey":   {func(h http.Header) { h.Set(HeaderHotkey, "5notanaddress") }, KindMalformed},
		"two hotkeys":  {func(h http.Header) { h.Add(HeaderHotkey, aliceSr) }, KindMalformed},
		"nonce exp":    {func(h http.Header) { h.Set(HeaderNonce, "17520768e9") }, KindMalformed},
		"nonce zero":   {func(h http.Header) { h.Set(HeaderNonce, "01752076800000000000") }, KindMalformed},
		"nonce plus":   {func(h http.Header) { h.Set(HeaderNonce, "+1752076800000000000") }, KindMalformed},
		"nonce big":    {func(h http.Header) { h.Set(HeaderNonce, "99999999999999999999") }, KindMalformed},
		"sig no 0x":    {func(h http.Header) { h.Set(HeaderSignature, goldenEdSig[2:]) }, KindMalformed},
		"sig short":    {func(h http.Header) { h.Set(HeaderSignature, "0xabcd") }, KindMalformed},
		"sig not hex":  {func(h http.Header) { h.Set(HeaderSignature, "0x"+strings.Repeat("zz", 64)) }, KindMalformed},
		"crypto sr":    {func(h http.Header) { h.Set(HeaderCrypto, "sr25519") }, KindMalformed},
		"hashed":       {func(h http.Header) { h.Set(HeaderCrypto, "hashed") }, KindUnsupportedScheme},
		"hashed-ed":    {func(h http.Header) { h.Set(HeaderCrypto, "hashed-ed25519") }, KindUnsupportedScheme},
		"bad receiver": {func(h http.Header) { h.Set(HeaderReceiver, "garbage") }, KindWrongReceiver},
	}
	for name, c := range cases {
		r := goldenRequest()
		c.mutate(r.Header)
		_, err := verifier(goldenNow).Verify(context.Background(), r)
		if KindOf(err) != c.kind {
			t.Errorf("%s: err = %v, want %s", name, err, c.kind)
		}
		var e *Error
		if errors.As(err, &e) && e.Message == "" {
			t.Errorf("%s: empty message", name)
		}
	}
	if !Present(goldenHeaders()) || Present(http.Header{}) {
		t.Fatal("Present")
	}
	// Uppercase hex is accepted: the payload does not include the signature.
	r := goldenRequest()
	r.Header.Set(HeaderSignature, "0x"+strings.ToUpper(goldenEdSig[2:]))
	if _, err := verifier(goldenNow).Verify(context.Background(), r); err != nil {
		t.Fatalf("uppercase signature hex: %v", err)
	}
}

// countingStore records how often it is consulted.
type countingStore struct {
	MemoryNonceStore
	calls atomic.Int32
}

func (c *countingStore) Record(ctx context.Context, hotkey ss58.PublicKey, nonce int64, exp time.Time) (bool, error) {
	c.calls.Add(1)
	return c.MemoryNonceStore.Record(ctx, hotkey, nonce, exp)
}

// No per-hotkey state is touched before receiver and freshness pass, and
// the replay store not before the signature verifies.
func TestStateIsReachedOnlyInOrder(t *testing.T) {
	t.Parallel()
	store := &countingStore{}
	var lookups atomic.Int32
	v := &Verifier{
		Receivers: []ss58.PublicKey{ss58.MustDecode(bobSr)},
		Store:     store,
		Now:       goldenNow,
		TrustedScheme: func(context.Context, ss58.PublicKey) (keys.Scheme, bool, error) {
			lookups.Add(1)
			return keys.Ed25519, true, nil
		},
	}
	ctx := context.Background()
	wrongReceiver := goldenRequest()
	wrongReceiver.Header.Set(HeaderReceiver, aliceSr)
	stale := goldenRequest()
	staleV := *v
	staleV.Now = func() time.Time { return goldenNow().Add(time.Minute) }
	malformed := goldenRequest()
	malformed.Header.Set(HeaderNonce, "x")
	if _, err := v.Verify(ctx, wrongReceiver); KindOf(err) != KindWrongReceiver {
		t.Fatal(err)
	}
	if _, err := staleV.Verify(ctx, stale); KindOf(err) != KindStale {
		t.Fatal(err)
	}
	if _, err := v.Verify(ctx, malformed); KindOf(err) != KindMalformed {
		t.Fatal(err)
	}
	if lookups.Load() != 0 || store.calls.Load() != 0 {
		t.Fatalf("state reached by unbound/stale/malformed requests: lookups=%d store=%d", lookups.Load(), store.calls.Load())
	}
	badSig := goldenRequest()
	badSig.Header.Set(HeaderSignature, "0x"+strings.Repeat("00", 64))
	if _, err := v.Verify(ctx, badSig); KindOf(err) != KindBadSignature {
		t.Fatal(err)
	}
	if lookups.Load() != 1 || store.calls.Load() != 0 {
		t.Fatalf("bad signature: lookups=%d store=%d", lookups.Load(), store.calls.Load())
	}
	// Nothing was poisoned: the golden request still verifies once.
	if _, err := v.Verify(ctx, goldenRequest()); err != nil {
		t.Fatal(err)
	}
	if store.calls.Load() != 1 {
		t.Fatalf("store calls = %d", store.calls.Load())
	}
}

// A scheme conflicting with the pinned one is refused with exactly the
// message of a bad signature, so probing cannot reveal the pinned scheme.
func TestPinnedSchemeConflictDoesNotLeak(t *testing.T) {
	t.Parallel()
	pinned := func(scheme keys.Scheme, found bool, err error) *Verifier {
		v := verifier(goldenNow)
		v.TrustedScheme = func(context.Context, ss58.PublicKey) (keys.Scheme, bool, error) { return scheme, found, err }
		return v
	}
	ctx := context.Background()
	_, conflict := pinned(keys.Sr25519, true, nil).Verify(ctx, goldenRequest())
	bad := goldenRequest()
	bad.Header.Set(HeaderSignature, "0x"+strings.Repeat("11", 64))
	_, badSig := pinned(keys.Ed25519, true, nil).Verify(ctx, bad)
	if KindOf(conflict) != KindBadSignature || conflict.Error() != badSig.Error() {
		t.Fatalf("conflict %v vs bad signature %v", conflict, badSig)
	}
	if _, err := pinned(keys.Ed25519, true, nil).Verify(ctx, goldenRequest()); err != nil {
		t.Fatalf("matching pin refused: %v", err)
	}
	if _, err := pinned("", false, nil).Verify(ctx, goldenRequest()); err != nil {
		t.Fatalf("unpinned refused: %v", err)
	}
	if _, err := pinned("", false, errors.New("db down")).Verify(ctx, goldenRequest()); !errors.Is(err, ErrUnavailable) || KindOf(err) != "" {
		t.Fatalf("lookup failure = %v", err)
	}
}

type failingStore struct{}

func (failingStore) Record(context.Context, ss58.PublicKey, int64, time.Time) (bool, error) {
	return false, errors.New("store down")
}

func TestStoreFailuresAreUnavailableNotRefusals(t *testing.T) {
	t.Parallel()
	v := verifier(goldenNow)
	v.Store = failingStore{}
	if _, err := v.Verify(context.Background(), goldenRequest()); !errors.Is(err, ErrUnavailable) || KindOf(err) != "" {
		t.Fatalf("err = %v", err)
	}
	v.Store = nil
	if _, err := v.Verify(context.Background(), goldenRequest()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil store err = %v", err)
	}
	if _, err := (&Verifier{Store: &MemoryNonceStore{}, Now: goldenNow}).Verify(context.Background(), goldenRequest()); KindOf(err) != KindWrongReceiver {
		t.Fatalf("no receivers: %v", err)
	}
}

func TestMemoryNonceStoreExpires(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	m := &MemoryNonceStore{Now: func() time.Time { return now }}
	k := ss58.MustDecode(aliceSr)
	ctx := context.Background()
	if ok, _ := m.Record(ctx, k, 1, now.Add(12*time.Second)); !ok {
		t.Fatal("first")
	}
	if ok, _ := m.Record(ctx, k, 1, now.Add(12*time.Second)); ok {
		t.Fatal("replay accepted")
	}
	if ok, _ := m.Record(ctx, ss58.MustDecode(bobSr), 1, now.Add(12*time.Second)); !ok {
		t.Fatal("same nonce, other hotkey refused")
	}
	now = now.Add(13 * time.Second)
	if ok, _ := m.Record(ctx, k, 2, now.Add(12*time.Second)); !ok || m.Len() != 1 {
		t.Fatalf("expired pairs not swept: len=%d", m.Len())
	}
}

func TestRequestTargetIsTheRawWireForm(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodGet, "/a%20b?q=1&x=%2F", nil)
	if got := RequestTarget(r); got != "/a%20b?q=1&x=%2F" {
		t.Fatalf("target = %q", got)
	}
	r.RequestURI = ""
	if got := RequestTarget(r); got != "/a%20b?q=1&x=%2F" {
		t.Fatalf("fallback target = %q", got)
	}
}

func TestRequestTargetReducesAbsoluteFormToRawPathAndQuery(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"http://example.com/a%20b?q=1&x=%2F": "/a%20b?q=1&x=%2F",
		"https://example.com:8443/p":         "/p",
		"http://example.com?q=1":             "/?q=1",
		"http://example.com":                 "/",
		"/already/origin?x=http://y/z":       "/already/origin?x=http://y/z",
		"*":                                  "*",
		"example.com:443":                    "example.com:443",
	} {
		if got := originForm(in); got != want {
			t.Errorf("originForm(%q) = %q, want %q", in, got, want)
		}
	}

	// End to end: sign as a client does, then verify the same request as
	// a server receives it in absolute form (through a forward proxy).
	alice := signer(t, keys.Sr25519, "//Alice")
	out, _ := http.NewRequest(http.MethodPost, "http://example.com/a%20b?q=1", strings.NewReader("x"))
	if err := SignRequest(alice, out, bobSr); err != nil {
		t.Fatal(err)
	}
	in := httptest.NewRequest(http.MethodPost, "http://example.com/a%20b?q=1", strings.NewReader("x"))
	if in.RequestURI != "http://example.com/a%20b?q=1" {
		t.Fatalf("test request is not absolute-form: %q", in.RequestURI)
	}
	in.Header = out.Header.Clone()
	v := &Verifier{Receivers: []ss58.PublicKey{ss58.MustDecode(bobSr)}, Store: &MemoryNonceStore{}}
	if _, _, err := VerifyHTTP(context.Background(), v, in, 0); err != nil {
		t.Fatalf("absolute-form request refused: %v", err)
	}
}

func TestSignRequestDropsStaleCryptoHeader(t *testing.T) {
	t.Parallel()
	r, _ := http.NewRequest(http.MethodPost, "http://example.com/p", strings.NewReader("x"))
	if err := SignRequest(signer(t, keys.Ed25519, "//Alice"), r, bobSr); err != nil {
		t.Fatal(err)
	}
	if r.Header.Get(HeaderCrypto) != "ed25519" {
		t.Fatal("ed25519 signature without its crypto header")
	}
	if err := SignRequest(signer(t, keys.Sr25519, "//Alice"), r, bobSr); err != nil {
		t.Fatal(err)
	}
	if got := r.Header.Values(HeaderCrypto); len(got) != 0 {
		t.Fatalf("stale crypto header after sr25519 re-sign: %q", got)
	}
	in := httptest.NewRequest(http.MethodPost, "/p", strings.NewReader("x"))
	in.Header = r.Header.Clone()
	v := &Verifier{Receivers: []ss58.PublicKey{ss58.MustDecode(bobSr)}, Store: &MemoryNonceStore{}}
	if c, _, err := VerifyHTTP(context.Background(), v, in, 0); err != nil || c.HotkeySS58 != aliceSr {
		t.Fatalf("sr25519 re-sign = %+v, %v", c, err)
	}
}

type closeTracker struct {
	io.Reader
	closed bool
}

func (c *closeTracker) Close() error { c.closed = true; return nil }

func TestTransportWithoutSignerClosesBody(t *testing.T) {
	t.Parallel()
	body := &closeTracker{Reader: strings.NewReader("x")}
	r, _ := http.NewRequest(http.MethodPost, "http://example.com/p", body)
	if _, err := (&Transport{Receiver: bobSr}).RoundTrip(r); err == nil {
		t.Fatal("a Transport with no Signer sent the request")
	}
	if !body.closed {
		t.Fatal("request body left open on the error path")
	}
}

func TestSignRefusesUnboundAndBadReceiver(t *testing.T) {
	t.Parallel()
	s := signer(t, keys.Sr25519, "//Alice")
	for _, r := range []string{"", "-", "garbage"} {
		if _, err := Sign(s, Input{Method: "GET", Target: "/", Receiver: r}); err == nil {
			t.Errorf("receiver %q accepted", r)
		}
	}
	a, _ := Sign(s, Input{Method: "GET", Target: "/", Receiver: bobSr})
	b, _ := Sign(s, Input{Method: "GET", Target: "/", Receiver: bobSr})
	if a.Get(HeaderNonce) == b.Get(HeaderNonce) {
		t.Fatal("two signatures shared a nonce")
	}
}

// End to end: Transport signs, Middleware verifies, the handler gets the
// caller and the exact body; a replayed request is refused.
func TestTransportAndMiddleware(t *testing.T) {
	t.Parallel()
	bob := ss58.MustDecode(bobSr)
	v := &Verifier{Receivers: []ss58.PublicKey{bob}, Store: &MemoryNonceStore{}}
	var seen atomic.Value
	handler := Middleware(v, MiddlewareOptions{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := CallerFrom(r.Context())
		if !ok {
			t.Error("no caller")
		}
		b, _ := io.ReadAll(r.Body)
		seen.Store(c.HotkeySS58 + "|" + string(b))
		_, _ = w.Write([]byte("ok"))
	}))
	srv := httptest.NewServer(handler)
	defer srv.Close()

	for _, scheme := range []keys.Scheme{keys.Sr25519, keys.Ed25519} {
		alice := signer(t, scheme, "//Alice")
		client := Client(alice, bobSr)
		body := `{"model":"m","messages":[]}`
		rsp, err := client.Post(srv.URL+"/v1/chat/completions?x=a%20b", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, rsp.Body)
		rsp.Body.Close()
		if rsp.StatusCode != 200 || seen.Load() != alice.Address()+"|"+body {
			t.Fatalf("%s: status %d, seen %v", scheme, rsp.StatusCode, seen.Load())
		}
		// GET with no body.
		rsp, err = client.Get(srv.URL + "/v1/models")
		if err != nil || rsp.StatusCode != 200 {
			t.Fatalf("%s GET: %v %v", scheme, rsp, err)
		}
		rsp.Body.Close()
	}

	// Replay the exact signed request.
	alice := signer(t, keys.Sr25519, "//Alice")
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/p", bytes.NewReader([]byte("x")))
	if err := SignRequest(alice, req, bobSr); err != nil {
		t.Fatal(err)
	}
	send := func() (int, string) {
		r2 := req.Clone(context.Background())
		r2.Body, _ = req.GetBody()
		rsp, err := http.DefaultClient.Do(r2)
		if err != nil {
			t.Fatal(err)
		}
		defer rsp.Body.Close()
		b, _ := io.ReadAll(rsp.Body)
		return rsp.StatusCode, string(b)
	}
	if code, _ := send(); code != 200 {
		t.Fatalf("first send %d", code)
	}
	if code, b := send(); code != 401 || !strings.Contains(b, string(KindReplayed)) {
		t.Fatalf("replay = %d %s", code, b)
	}

	// Unsigned: 401 malformed; Optional passes it through.
	rsp, _ := http.Get(srv.URL + "/p")
	if rsp.StatusCode != 401 || rsp.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("unsigned = %d", rsp.StatusCode)
	}
	rsp.Body.Close()
	opt := httptest.NewServer(Middleware(v, MiddlewareOptions{Optional: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := CallerFrom(r.Context()); ok {
			t.Error("caller on an unsigned request")
		}
	})))
	defer opt.Close()
	rsp, _ = http.Get(opt.URL)
	if rsp.StatusCode != 200 {
		t.Fatalf("optional unsigned = %d", rsp.StatusCode)
	}
	rsp.Body.Close()
}

func TestMiddlewareBodyLimitAndUnavailable(t *testing.T) {
	t.Parallel()
	bob := ss58.MustDecode(bobSr)
	alice := signer(t, keys.Ed25519, "//Alice")
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	small := httptest.NewServer(Middleware(&Verifier{Receivers: []ss58.PublicKey{bob}, Store: &MemoryNonceStore{}}, MiddlewareOptions{MaxBodyBytes: 4})(ok))
	defer small.Close()
	rsp, err := Client(alice, bobSr).Post(small.URL, "text/plain", strings.NewReader("12345"))
	if err != nil || rsp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large = %v %v", rsp, err)
	}
	rsp.Body.Close()
	down := httptest.NewServer(Middleware(&Verifier{Receivers: []ss58.PublicKey{bob}, Store: failingStore{}}, MiddlewareOptions{})(ok))
	defer down.Close()
	rsp, err = Client(alice, bobSr).Post(down.URL, "text/plain", strings.NewReader("1"))
	if err != nil || rsp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("store down = %v %v", rsp, err)
	}
	rsp.Body.Close()
}
