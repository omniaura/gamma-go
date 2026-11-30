package services

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/omniaura/gamma-go/ss58"
)

const (
	aliceSr = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
	bobSr   = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
)

// The standard's minimum document, plus fields it does not name.
const exampleDoc = `{
  "name": "Example",
  "description": "An example service",
  "publishers": [{ "netuid": 53, "hotkey": "` + aliceSr + `" }],
  "services": [{ "type": "openapi", "endpoint": "https://api.example.com/openapi.json", "models": "https://api.example.com/v1/models" }],
  "payments": [{ "type": "gamma", "signature": "btauth/1", "balance": "https://api.example.com/gamma/balance" }],
  "pricing": "https://api.example.com/pricing.json",
  "logo": "https://example.com/logo.png"
}`

func TestParseValidateRoundTrip(t *testing.T) {
	t.Parallel()
	d, err := Parse([]byte(exampleDoc))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("valid document refused: %v", err)
	}
	if err := d.ValidateFor(53, ss58.MustDecode(aliceSr)); err != nil {
		t.Fatalf("ValidateFor: %v", err)
	}
	p, ok := d.GammaPayment()
	if !ok || p.Balance != "https://api.example.com/gamma/balance" {
		t.Fatalf("gamma payment = %+v", p)
	}
	if hk := d.PublisherHotkeys(53); len(hk) != 1 || hk[0] != ss58.MustDecode(aliceSr) || len(d.PublisherHotkeys(1)) != 0 {
		t.Fatalf("publishers = %v", hk)
	}
	out, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var a, b map[string]any
	_ = json.Unmarshal([]byte(exampleDoc), &a)
	_ = json.Unmarshal(out, &b)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatalf("round trip lost fields:\n%s\n%s", ja, jb)
	}
}

func TestValidateListsEveryProblem(t *testing.T) {
	t.Parallel()
	d := &Document{
		Publishers: []Publisher{{Netuid: 53, Hotkey: "nope"}},
		Services:   []Service{{Endpoint: "/openapi.json"}},
		Payments:   []Payment{{Type: "gamma", Signature: "hmac", Balance: "balance"}},
		Pricing:    "pricing.json",
	}
	err := d.Validate()
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v", err)
	}
	fields := map[string]bool{}
	for _, p := range ve.Problems {
		fields[p.Field] = true
	}
	for _, f := range []string{"name", "publishers[0].hotkey", "services[0].type", "services[0].endpoint", "payments[gamma].signature", "payments[gamma].balance", "pricing"} {
		if !fields[f] {
			t.Errorf("missing problem %s in %v", f, err)
		}
	}
	empty := &Document{Name: "x"}
	if err := empty.Validate(); err == nil || !strings.Contains(err.Error(), "payments") || !strings.Contains(err.Error(), "services") {
		t.Fatalf("empty doc = %v", err)
	}
	good, _ := Parse([]byte(exampleDoc))
	if err := good.ValidateFor(53, ss58.MustDecode(bobSr)); err == nil {
		t.Fatal("an unlisted hotkey passed ValidateFor")
	}
	if _, err := Parse([]byte("# Services\n\nmarkdown")); err == nil {
		t.Fatal("markdown accepted")
	}
	if _, err := Parse([]byte(`["a"]`)); err == nil {
		t.Fatal("array accepted")
	}
}

func TestHandlerServesCORSJSON(t *testing.T) {
	t.Parallel()
	d, _ := Parse([]byte(exampleDoc))
	rec := httptest.NewRecorder()
	Handler(d).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/services.json", nil))
	if rec.Code != 200 || rec.Header().Get("Access-Control-Allow-Origin") != "*" || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
	back, err := Parse(rec.Body.Bytes())
	if err != nil || back.Validate() != nil {
		t.Fatalf("served document: %v", err)
	}
}

func TestFormatParseUSD(t *testing.T) {
	t.Parallel()
	for units, want := range map[uint64]string{0: "0.00", 1_500_000_000: "1.50", 5_000_000_000: "5.00", 1: "0.000000001", 1_250_000_000: "1.25", 3_123_000_000: "3.123", 18_446_744_073_709_551_615: "18446744073.709551615"} {
		if got := FormatUSD(units); got != want {
			t.Errorf("FormatUSD(%d) = %s, want %s", units, got, want)
		}
		if back, err := ParseUSD(want); err != nil || back != units {
			t.Errorf("ParseUSD(%s) = %d %v", want, back, err)
		}
	}
	for s, want := range map[string]uint64{"0": 0, "12": 12_000_000_000, "3.75": 3_750_000_000} {
		if got, err := ParseUSD(s); err != nil || got != want {
			t.Errorf("ParseUSD(%s) = %d %v", s, got, err)
		}
	}
	for _, bad := range []string{"", "-1", "+1", "1.", ".5", "1e3", "1.0000000001", "18446744073.709551616", "99999999999999999999", "1,00", " 1"} {
		if _, err := ParseUSD(bad); err == nil {
			t.Errorf("ParseUSD(%q) accepted", bad)
		}
	}
}

func TestBalance(t *testing.T) {
	t.Parallel()
	hk := ss58.MustDecode(aliceSr)
	b := NewBalance(hk, 5_000_000_000, 3_750_000_000)
	want := Balance{Hotkey: aliceSr, CreditedUSD: "5.00", UsedUSD: "1.25", RemainingUSD: "3.75"}
	if b != want || b.Validate() != nil {
		t.Fatalf("balance = %+v", b)
	}
	// Funded another way too: remaining above credited never shows negative use.
	if b := NewBalance(hk, 1_000_000_000, 4_000_000_000); b.UsedUSD != "0.00" {
		t.Fatalf("used = %s", b.UsedUSD)
	}
	if z := ZeroBalance(hk); z.CreditedUSD != "0.00" || z.RemainingUSD != "0.00" {
		t.Fatalf("zero = %+v", z)
	}
	if (Balance{Hotkey: "x", CreditedUSD: "1", UsedUSD: "-1", RemainingUSD: "a"}).Validate() == nil {
		t.Fatal("bad balance accepted")
	}

	h := BalanceHandler(func(_ context.Context, k ss58.PublicKey) (uint64, uint64, error) {
		if k == hk {
			return 5_000_000_000, 3_750_000_000, nil
		}
		if k == ss58.MustDecode(bobSr) {
			return 0, 0, errors.New("db down")
		}
		return 0, 0, nil
	})
	get := func(q string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/gamma/balance"+q, nil))
		body, _ := io.ReadAll(rec.Body)
		return rec.Code, strings.TrimSpace(string(body))
	}
	if code, body := get("?hotkey=" + aliceSr); code != 200 || body != `{"hotkey":"`+aliceSr+`","credited_usd":"5.00","used_usd":"1.25","remaining_usd":"3.75"}` {
		t.Fatalf("known = %d %s", code, body)
	}
	unknown := "5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y" // //Charlie
	if code, body := get("?hotkey=" + unknown); code != 200 || !strings.Contains(body, `"remaining_usd":"0.00"`) {
		t.Fatalf("unknown hotkey must answer zeros, not 404: %d %s", code, body)
	}
	if code, _ := get("?hotkey=nope"); code != 400 {
		t.Fatalf("bad hotkey = %d", code)
	}
	if code, _ := get("?hotkey=" + bobSr); code != 503 {
		t.Fatalf("failure = %d", code)
	}
}

func TestPaymentRequired(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	WritePaymentRequired(rec, PaymentRequired{RemainingUSD: "0.00", RequiredUSD: "0.02"})
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status %d", rec.Code)
	}
	var p PaymentRequired
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || p.Validate() != nil || p.Error != ErrorInsufficientBalance {
		t.Fatalf("body %s: %v", rec.Body, err)
	}
	if (PaymentRequired{Error: "nope"}).Validate() == nil {
		t.Fatal("wrong code accepted")
	}
}

func TestRoundTripKeepsExplicitlyEmptyKnownFields(t *testing.T) {
	t.Parallel()
	doc := func(b []byte) (json.Marshaler, error) {
		var d Document
		if err := json.Unmarshal(b, &d); err != nil {
			return nil, err
		}
		return d, nil
	}
	pay := func(b []byte) (json.Marshaler, error) {
		var p Payment
		if err := json.Unmarshal(b, &p); err != nil {
			return nil, err
		}
		return p, nil
	}
	for _, tc := range []struct {
		in     string
		decode func([]byte) (json.Marshaler, error)
	}{
		{`{"name":"n","description":"d","docs":"","pricing":null,"publishers":[],"services":[],"payments":[]}`, doc},
		{`{"type":"gamma","signature":"","balance":"https://b"}`, pay},
		{`{"type":"gamma","signature":"btauth/1","balance":"https://b","x":1}`, pay},
	} {
		v, err := tc.decode([]byte(tc.in))
		if err != nil {
			t.Fatal(err)
		}
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var a, b map[string]any
		_ = json.Unmarshal([]byte(tc.in), &a)
		_ = json.Unmarshal(out, &b)
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		if string(ja) != string(jb) {
			t.Errorf("round trip changed %s:\n got %s", ja, jb)
		}
	}
	// A value set after decoding wins over the empty one kept for it.
	var p Payment
	if err := json.Unmarshal([]byte(`{"type":"gamma","signature":""}`), &p); err != nil {
		t.Fatal(err)
	}
	p.Signature = "btauth/1"
	out, _ := json.Marshal(p)
	var got map[string]string
	if err := json.Unmarshal(out, &got); err != nil || len(got) != 2 || got["signature"] != "btauth/1" || got["type"] != "gamma" {
		t.Fatalf("set field = %s", out)
	}
}

func TestPaymentRequiredValidatesAmounts(t *testing.T) {
	t.Parallel()
	ok := []PaymentRequired{
		{Error: ErrorInsufficientBalance},
		{Error: ErrorInsufficientBalance, RemainingUSD: "0", RequiredUSD: "0.02"},
		{Error: ErrorInsufficientBalance, RemainingUSD: "1.5"},
	}
	for _, p := range ok {
		if err := p.Validate(); err != nil {
			t.Errorf("%+v refused: %v", p, err)
		}
	}
	for _, tc := range []struct {
		p      PaymentRequired
		fields []string
	}{
		{PaymentRequired{Error: ErrorInsufficientBalance, RemainingUSD: "abc"}, []string{"remaining_usd"}},
		{PaymentRequired{Error: ErrorInsufficientBalance, RequiredUSD: "-1"}, []string{"required_usd"}},
		{PaymentRequired{Error: "nope", RemainingUSD: "1.", RequiredUSD: "1e3"}, []string{"error", "remaining_usd", "required_usd"}},
	} {
		var ve *ValidationError
		if err := tc.p.Validate(); !errors.As(err, &ve) {
			t.Fatalf("%+v accepted: %v", tc.p, err)
		}
		var got []string
		for _, pr := range ve.Problems {
			got = append(got, pr.Field)
		}
		if strings.Join(got, ",") != strings.Join(tc.fields, ",") {
			t.Errorf("%+v problems = %v, want %v", tc.p, got, tc.fields)
		}
	}
}
