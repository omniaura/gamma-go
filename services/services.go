// Package services holds the documents a gamma-accepting service publishes
// under the Gamma Integration Standard V1.3: the services document that its
// on-chain set_service URL points at, the per-hotkey balance response, and
// the 402 body for a balance that cannot cover a request.
package services

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/omniaura/gamma-go/ss58"
)

// Values the standard fixes.
const (
	PaymentTypeGamma = "gamma"
	SignatureBtauth1 = "btauth/1"
	ServiceOpenAPI   = "openapi"
	// ErrorInsufficientBalance is the 402 body's error code.
	ErrorInsufficientBalance = "insufficient_balance"
)

// Document is the services document. Fields the standard does not name are
// kept in Extra so a document round-trips.
type Document struct {
	// Extra holds every other top-level field, verbatim, and any named
	// field that was present but empty (for example "docs": ""), so that
	// it round-trips. A non-empty struct field takes precedence over it.
	Extra       map[string]json.RawMessage `json:"-"`
	Name        string                     `json:"name"`
	Description string                     `json:"description"`
	// Pricing is a URL of a machine-readable (JSON) price list, unless the
	// prices are in the linked spec.
	Pricing    string      `json:"pricing,omitempty"`
	Docs       string      `json:"docs,omitempty"`
	Publishers []Publisher `json:"publishers"`
	Services   []Service   `json:"services"`
	Payments   []Payment   `json:"payments"`
}

// Publisher is one hotkey the service has published under. Customers spend
// only at listed hotkeys, so list every one, including older ones.
type Publisher struct {
	Hotkey string `json:"hotkey"`
	Netuid uint16 `json:"netuid"`
}

// Service is one machine-readable entry point, preferably an OpenAPI spec.
type Service struct {
	Extra    map[string]json.RawMessage `json:"-"`
	Type     string                     `json:"type"`
	Endpoint string                     `json:"endpoint"`
}

// Payment is one accepted payment. The gamma entry has Type "gamma",
// Signature "btauth/1" and the balance URL.
type Payment struct {
	Extra     map[string]json.RawMessage `json:"-"`
	Type      string                     `json:"type"`
	Signature string                     `json:"signature,omitempty"`
	Balance   string                     `json:"balance,omitempty"`
}

// GammaPayment returns the gamma payment entry, if any.
func (d *Document) GammaPayment() (Payment, bool) {
	for _, p := range d.Payments {
		if p.Type == PaymentTypeGamma {
			return p, true
		}
	}
	return Payment{}, false
}

// PublisherHotkeys returns the publisher hotkeys listed for netuid.
// Entries that are not valid SS58 are skipped; Validate reports them.
func (d *Document) PublisherHotkeys(netuid uint16) []ss58.PublicKey {
	var out []ss58.PublicKey
	for _, p := range d.Publishers {
		if p.Netuid != netuid {
			continue
		}
		if pub, _, err := ss58.Decode(p.Hotkey); err == nil {
			out = append(out, pub)
		}
	}
	return out
}

// Problem is one way a document falls short of the standard.
type Problem struct {
	Field   string
	Message string
}

// ValidationError lists every problem found.
type ValidationError struct{ Problems []Problem }

func (e *ValidationError) Error() string {
	parts := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		parts[i] = p.Field + ": " + p.Message
	}
	return "services: invalid document: " + strings.Join(parts, "; ")
}

// Validate checks the requirements of the standard that a document can
// show on its own: a name, at least one valid publisher, at least one
// service with a type and an absolute http(s) endpoint, and a gamma payment
// with signature "btauth/1" and an absolute balance URL. It cannot check
// that the linked spec covers every paid route; that needs a fetch.
func (d *Document) Validate() error {
	var ps []Problem
	add := func(field, format string, args ...any) {
		ps = append(ps, Problem{Field: field, Message: fmt.Sprintf(format, args...)})
	}
	if strings.TrimSpace(d.Name) == "" {
		add("name", "is required")
	}
	if len(d.Publishers) == 0 {
		add("publishers", "must list every hotkey the service has published under")
	}
	for i, p := range d.Publishers {
		if _, _, err := ss58.Decode(p.Hotkey); err != nil {
			add(fmt.Sprintf("publishers[%d].hotkey", i), "is not a valid SS58 address")
		}
	}
	if len(d.Services) == 0 {
		add("services", "must link a machine-readable spec of every paid route")
	}
	for i, s := range d.Services {
		if s.Type == "" {
			add(fmt.Sprintf("services[%d].type", i), "is required (\"openapi\" preferred)")
		}
		if !absoluteHTTP(s.Endpoint) {
			add(fmt.Sprintf("services[%d].endpoint", i), "must be an absolute http(s) URL")
		}
	}
	gamma, ok := d.GammaPayment()
	switch {
	case !ok:
		add("payments", "must include a {\"type\": \"gamma\"} entry")
	default:
		if gamma.Signature != SignatureBtauth1 {
			add("payments[gamma].signature", "must be %q", SignatureBtauth1)
		}
		if !absoluteHTTP(gamma.Balance) {
			add("payments[gamma].balance", "must be an absolute http(s) URL")
		}
	}
	if d.Pricing != "" && !absoluteHTTP(d.Pricing) {
		add("pricing", "must be an absolute http(s) URL")
	}
	if len(ps) > 0 {
		return &ValidationError{Problems: ps}
	}
	return nil
}

// ValidateFor is Validate plus: hotkey is listed as a publisher on netuid.
func (d *Document) ValidateFor(netuid uint16, hotkey ss58.PublicKey) error {
	err := d.Validate()
	for _, p := range d.PublisherHotkeys(netuid) {
		if p == hotkey {
			return err
		}
	}
	missing := Problem{Field: "publishers", Message: fmt.Sprintf("does not list %s on netuid %d", hotkey, netuid)}
	var ve *ValidationError
	if errors.As(err, &ve) {
		ve.Problems = append(ve.Problems, missing)
		return ve
	}
	return &ValidationError{Problems: []Problem{missing}}
}

func absoluteHTTP(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// Parse decodes a services document. It refuses anything that is not a
// JSON object (the standard requires JSON, not Markdown) but does not
// validate; call Validate.
func Parse(data []byte) (*Document, error) {
	var d Document
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("services: the document is not a JSON object: %w", err)
	}
	return &d, nil
}

// Handler serves doc as JSON with Access-Control-Allow-Origin: *, as the
// standard requires.
func Handler(doc *Document) http.Handler {
	body, err := json.Marshal(doc)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if err != nil {
			http.Error(w, "services document unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = w.Write(body)
	})
}
