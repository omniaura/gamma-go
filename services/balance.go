package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/omniaura/gamma-go/ss58"
)

// UnitsPerUSD is the fixed point this package formats: the chain's gamma
// scale, 10^9 units per US dollar (1 gamma = 1 USD).
const UnitsPerUSD = 1_000_000_000

// Balance is the balance endpoint's response for one hotkey. Amounts are
// decimal strings of USD. RemainingUSD is the hotkey's whole spendable
// balance however it was funded; CreditedUSD what its gamma spends have
// credited; UsedUSD what it has used. An unknown hotkey answers zeros.
type Balance struct {
	Hotkey       string `json:"hotkey"`
	CreditedUSD  string `json:"credited_usd"`
	UsedUSD      string `json:"used_usd"`
	RemainingUSD string `json:"remaining_usd"`
}

// NewBalance builds a Balance from unit amounts. UsedUSD is
// max(credited - remaining, 0), so a balance also funded another way never
// shows negative use.
func NewBalance(hotkey ss58.PublicKey, creditedUnits, remainingUnits uint64) Balance {
	var used uint64
	if creditedUnits > remainingUnits {
		used = creditedUnits - remainingUnits
	}
	return Balance{
		Hotkey:       hotkey.String(),
		CreditedUSD:  FormatUSD(creditedUnits),
		UsedUSD:      FormatUSD(used),
		RemainingUSD: FormatUSD(remainingUnits),
	}
}

// ZeroBalance is the answer for a hotkey the service has never seen.
func ZeroBalance(hotkey ss58.PublicKey) Balance { return NewBalance(hotkey, 0, 0) }

// FormatUSD writes units as a decimal with at least two places and no
// trailing zeros past them: 1_500_000_000 is "1.50", 1 is "0.000000001".
func FormatUSD(units uint64) string {
	whole := units / UnitsPerUSD
	frac := fmt.Sprintf("%09d", units%UnitsPerUSD)
	frac = strings.TrimRight(frac, "0")
	for len(frac) < 2 {
		frac += "0"
	}
	return strconv.FormatUint(whole, 10) + "." + frac
}

// ErrBadAmount means a string is not a non-negative decimal with at most
// nine places.
var ErrBadAmount = errors.New("services: amount must be a non-negative decimal string with at most 9 places")

// ParseUSD reads a decimal USD string ("3.75", "0", "12") into units. It
// refuses signs, exponents, more than nine places and overflow.
func ParseUSD(s string) (uint64, error) {
	whole, frac, hasDot := strings.Cut(s, ".")
	if whole == "" || (hasDot && frac == "") || len(frac) > 9 || !digits(whole) || !digits(frac) {
		return 0, ErrBadAmount
	}
	w, err := strconv.ParseUint(whole, 10, 64)
	if err != nil || w > (1<<64-1)/UnitsPerUSD {
		return 0, ErrBadAmount
	}
	var f uint64
	if frac != "" {
		f, _ = strconv.ParseUint(frac+strings.Repeat("0", 9-len(frac)), 10, 64)
	}
	total := w*UnitsPerUSD + f
	if total < w*UnitsPerUSD {
		return 0, ErrBadAmount
	}
	return total, nil
}

func digits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Validate checks the shape a client relies on: a valid SS58 hotkey and
// three decimal strings.
func (b Balance) Validate() error {
	var ps []Problem
	if _, _, err := ss58.Decode(b.Hotkey); err != nil {
		ps = append(ps, Problem{Field: "hotkey", Message: "is not a valid SS58 address"})
	}
	for _, f := range []struct{ name, v string }{{"credited_usd", b.CreditedUSD}, {"used_usd", b.UsedUSD}, {"remaining_usd", b.RemainingUSD}} {
		if _, err := ParseUSD(f.v); err != nil {
			ps = append(ps, Problem{Field: f.name, Message: "must be a decimal string of USD"})
		}
	}
	if len(ps) > 0 {
		return &ValidationError{Problems: ps}
	}
	return nil
}

// BalanceFunc answers the balance of one hotkey in units: what its gamma
// spends have credited and what it can spend now. An unknown hotkey is
// (0, 0, nil), never an error.
type BalanceFunc func(ctx context.Context, hotkey ss58.PublicKey) (creditedUnits, remainingUnits uint64, err error)

// BalanceHandler serves GET <path>?hotkey=<ss58> as the standard's public
// balance endpoint. Wrap it in btauth.Middleware to require a signed
// request from that hotkey instead.
func BalanceHandler(fn BalanceFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		hotkey, _, err := ss58.Decode(r.URL.Query().Get("hotkey"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_hotkey", "message": "hotkey must be an SS58 address"})
			return
		}
		credited, remaining, err := fn(r.Context(), hotkey)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, NewBalance(hotkey, credited, remaining))
	})
}

// PaymentRequired is the 402 body: Error is "insufficient_balance". The
// optional fields help an agent top up without a human.
type PaymentRequired struct {
	Error        string `json:"error"`
	Message      string `json:"message,omitempty"`
	RemainingUSD string `json:"remaining_usd,omitempty"`
	RequiredUSD  string `json:"required_usd,omitempty"`
	Balance      string `json:"balance,omitempty"`
}

// Validate checks that the error code is the standard's and that each USD
// amount, when present, is a decimal string ParseUSD accepts, so an agent
// can rely on the top-up guidance.
func (p PaymentRequired) Validate() error {
	var ps []Problem
	if p.Error != ErrorInsufficientBalance {
		ps = append(ps, Problem{Field: "error", Message: fmt.Sprintf("must be %q", ErrorInsufficientBalance)})
	}
	for _, f := range []struct{ name, v string }{{"remaining_usd", p.RemainingUSD}, {"required_usd", p.RequiredUSD}} {
		if f.v == "" {
			continue
		}
		if _, err := ParseUSD(f.v); err != nil {
			ps = append(ps, Problem{Field: f.name, Message: "must be a non-negative decimal string of USD"})
		}
	}
	if len(ps) > 0 {
		return &ValidationError{Problems: ps}
	}
	return nil
}

// WritePaymentRequired answers 402 with body (Error defaults to
// insufficient_balance). Do no work for the request.
func WritePaymentRequired(w http.ResponseWriter, body PaymentRequired) {
	if body.Error == "" {
		body.Error = ErrorInsufficientBalance
	}
	writeJSON(w, http.StatusPaymentRequired, body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
