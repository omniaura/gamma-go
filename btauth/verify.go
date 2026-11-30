package btauth

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/omniaura/gamma-go/keys"
	"github.com/omniaura/gamma-go/ss58"
)

// Kind classifies a refusal. Each matches an AuthError subclass of the
// Python SDK.
type Kind string

const (
	KindMalformed         Kind = "malformed_auth"
	KindUnsupportedScheme Kind = "unsupported_scheme"
	KindWrongReceiver     Kind = "wrong_receiver"
	KindStale             Kind = "stale_request"
	KindBadSignature      Kind = "bad_signature"
	KindReplayed          Kind = "replayed_request"
)

// Error is a refused request. Kind and Message are safe to return to the
// unauthenticated caller; answer it with 401.
type Error struct {
	Kind    Kind
	Message string
}

func (e *Error) Error() string { return "btauth: " + string(e.Kind) + ": " + e.Message }

func refuse(kind Kind, message string) *Error { return &Error{Kind: kind, Message: message} }

// KindOf returns the refusal kind of err, or "" when err is not a refusal.
func KindOf(err error) Kind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return ""
}

// ErrUnavailable wraps a failure of the replay store or of the trusted
// scheme lookup. It is not an authentication answer: the request may be
// valid, so answer a retryable 503 rather than 401.
var ErrUnavailable = errors.New("btauth: verification state unavailable")

// msgBadSignature is the one answer for both a bad signature and a scheme
// that conflicts with the pinned one, so a caller cannot learn which scheme
// a hotkey is pinned to by probing with signatures it cannot make.
const msgBadSignature = "the signature does not match this request"

// Headers is a parsed, shape-checked set of btauth/1 headers. The string
// fields are exactly as received: the payload is rebuilt from them.
type Headers struct {
	HotkeySS58   string
	ReceiverSS58 string
	NonceRaw     string
	Scheme       keys.Scheme
	Signature    []byte
	Nonce        int64
	Hotkey       ss58.PublicKey
	Receiver     ss58.PublicKey
}

// SignedAt is the time the nonce claims.
func (h *Headers) SignedAt() time.Time { return time.Unix(0, h.Nonce) }

func single(h http.Header, name string) (string, bool) {
	v := h.Values(name)
	switch len(v) {
	case 0:
		return "", true
	case 1:
		return v[0], true
	}
	return "", false
}

// Parse checks shape (step 1): every required header present exactly once
// and parseable, version 1, and a supported scheme. A missing or "-"
// receiver is a wrong-receiver refusal, as the SDK's default
// require_receiver makes it. Parse reads no state.
func Parse(h http.Header) (*Headers, error) {
	get := func(name string) (string, error) {
		v, ok := single(h, name)
		if !ok {
			return "", refuse(KindMalformed, name+" must appear once")
		}
		return v, nil
	}
	v, err := get(HeaderVersion)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(v) != Version {
		return nil, refuse(KindMalformed, "X-Bittensor-Version must be 1")
	}
	out := &Headers{}
	c, err := get(HeaderCrypto)
	if err != nil {
		return nil, err
	}
	switch c {
	case "":
		out.Scheme = keys.Sr25519
	case string(keys.Ed25519):
		out.Scheme = keys.Ed25519
	case "hashed", "hashed-ed25519":
		return nil, refuse(KindUnsupportedScheme, "hashed hotkeys are not supported here; sign with an sr25519 or ed25519 hotkey")
	default:
		return nil, refuse(KindMalformed, "X-Bittensor-Crypto must be omitted (sr25519) or ed25519")
	}
	if out.HotkeySS58, err = get(HeaderHotkey); err != nil {
		return nil, err
	}
	if out.HotkeySS58 == "" {
		return nil, refuse(KindMalformed, "X-Bittensor-Hotkey is required")
	}
	if out.Hotkey, _, err = ss58.Decode(out.HotkeySS58); err != nil {
		return nil, refuse(KindMalformed, "X-Bittensor-Hotkey is not a valid SS58 address")
	}
	if out.NonceRaw, err = get(HeaderNonce); err != nil {
		return nil, err
	}
	nonce, perr := strconv.ParseInt(out.NonceRaw, 10, 64)
	if perr != nil || nonce <= 0 || strconv.FormatInt(nonce, 10) != out.NonceRaw {
		return nil, refuse(KindMalformed, "X-Bittensor-Nonce must be unix time in nanoseconds, as a decimal string")
	}
	out.Nonce = nonce
	raw, err := get(HeaderSignature)
	if err != nil {
		return nil, err
	}
	if out.Signature, err = parseSignature(raw); err != nil {
		return nil, err
	}
	if out.ReceiverSS58, err = get(HeaderReceiver); err != nil {
		return nil, err
	}
	if out.ReceiverSS58 == "" || out.ReceiverSS58 == "-" {
		return nil, refuse(KindWrongReceiver, "X-Bittensor-Receiver is required and must be this service's hotkey")
	}
	if out.Receiver, _, err = ss58.Decode(out.ReceiverSS58); err != nil {
		return nil, refuse(KindWrongReceiver, "X-Bittensor-Receiver must be this service's hotkey")
	}
	return out, nil
}

func parseSignature(raw string) ([]byte, error) {
	bad := refuse(KindMalformed, "X-Bittensor-Signature must be 0x followed by 128 hex digits")
	if len(raw) != 2+2*keys.SignatureSize || !strings.HasPrefix(raw, "0x") {
		return nil, bad
	}
	sig := make([]byte, keys.SignatureSize)
	for i := range sig {
		hi, ok1 := unhex(raw[2+2*i])
		lo, ok2 := unhex(raw[3+2*i])
		if !ok1 || !ok2 {
			return nil, bad
		}
		sig[i] = hi<<4 | lo
	}
	return sig, nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// TrustedSchemeFunc returns the scheme server-side state pins for a sender.
// found is false when nothing is pinned yet; the header's scheme is then
// used, and a server that pins schemes should pin Caller.Scheme after the
// request verifies. Never derive the answer from request headers.
type TrustedSchemeFunc func(ctx context.Context, hotkey ss58.PublicKey) (scheme keys.Scheme, found bool, err error)

// Verifier checks btauth/1 requests addressed to one of Receivers. The zero
// value refuses everything; set Receivers and Store.
type Verifier struct {
	// Now defaults to time.Now.
	Now func() time.Time
	// Store is required: a request is never accepted without replay
	// protection.
	Store NonceStore
	// TrustedScheme, when set, is consulted after the receiver and
	// freshness checks pass, so a request that is unbound or stale never
	// reaches per-hotkey state.
	TrustedScheme TrustedSchemeFunc
	// Receivers are this service's hotkeys.
	Receivers []ss58.PublicKey
	// MaxAge and AllowedSkew default to 10 s and 2 s.
	MaxAge      time.Duration
	AllowedSkew time.Duration
}

// Request is what is verified: the received method, request target (wire
// form, see RequestTarget) and the raw body bytes.
type Request struct {
	Header http.Header
	Method string
	Target string
	Body   []byte
}

// Caller is an authenticated sender.
type Caller struct {
	SignedAt   time.Time
	HotkeySS58 string
	Scheme     keys.Scheme
	Nonce      int64
	Hotkey     ss58.PublicKey
}

// Verify runs every step in the normative order and returns the
// authenticated sender:
//
//  1. shape (Parse)
//  2. receiver, 3. freshness (CheckHeaders: no body, no state)
//  4. signature (CheckScheme against TrustedScheme, then VerifySignature)
//  5. replay (RecordNonce, only after the signature verified)
//
// A server that wants to shed traffic before reading the body can run the
// same steps itself; Middleware does.
func (v *Verifier) Verify(ctx context.Context, req Request) (*Caller, error) {
	hdr, err := Parse(req.Header)
	if err != nil {
		return nil, err
	}
	if err := v.CheckHeaders(hdr); err != nil {
		return nil, err
	}
	if err := v.CheckScheme(ctx, hdr); err != nil {
		return nil, err
	}
	if err := VerifySignature(req, hdr); err != nil {
		return nil, err
	}
	if err := v.RecordNonce(ctx, hdr); err != nil {
		return nil, err
	}
	return hdr.caller(), nil
}

func (h *Headers) caller() *Caller {
	return &Caller{HotkeySS58: h.HotkeySS58, Hotkey: h.Hotkey, Scheme: h.Scheme, Nonce: h.Nonce, SignedAt: h.SignedAt()}
}

func (v *Verifier) window() (maxAge, skew time.Duration) {
	maxAge, skew = v.MaxAge, v.AllowedSkew
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}
	if skew <= 0 {
		skew = DefaultAllowedSkew
	}
	return maxAge, skew
}

// CheckHeaders runs steps 2 and 3 on parsed headers: the receiver must be
// one of Receivers and the nonce within the freshness window. It needs
// neither the body nor any state.
func (v *Verifier) CheckHeaders(hdr *Headers) error {
	bound := false
	for _, r := range v.Receivers {
		if r == hdr.Receiver {
			bound = true
			break
		}
	}
	if !bound {
		return refuse(KindWrongReceiver, "X-Bittensor-Receiver must be this service's hotkey")
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	maxAge, skew := v.window()
	current := now()
	signedAt := hdr.SignedAt()
	if current.Sub(signedAt) > maxAge {
		return refuse(KindStale, "the request is too old; sign a fresh nonce for every attempt")
	}
	if signedAt.Sub(current) > skew {
		return refuse(KindStale, "the request nonce is in the future; check the client clock")
	}
	return nil
}

// CheckScheme compares the header's scheme with the one TrustedScheme pins
// for the sender, if any. Call it only after CheckHeaders. A conflict is a
// bad-signature refusal with the same message as a signature that does not
// verify.
func (v *Verifier) CheckScheme(ctx context.Context, hdr *Headers) error {
	if v.TrustedScheme == nil {
		return nil
	}
	pinned, found, err := v.TrustedScheme(ctx, hdr.Hotkey)
	if err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	if found && pinned != hdr.Scheme {
		return refuse(KindBadSignature, msgBadSignature)
	}
	return nil
}

// VerifySignature runs step 4: it rebuilds the payload from the received
// method, target and body (always rehashing the body) and verifies the
// signature under the header's scheme only.
func VerifySignature(req Request, hdr *Headers) error {
	payload := Payload(hdr.Scheme, req.Method, req.Target, BodyHash(req.Body), hdr.NonceRaw, hdr.HotkeySS58, hdr.ReceiverSS58)
	if !keys.Verify(hdr.Scheme, hdr.Hotkey, payload, hdr.Signature) {
		return refuse(KindBadSignature, msgBadSignature)
	}
	return nil
}

// RecordNonce runs step 5: it accepts the (hotkey, nonce) pair once. Call
// it only after the signature verified, so unauthenticated traffic cannot
// fill the store. The pair is kept until it could no longer be fresh.
func (v *Verifier) RecordNonce(ctx context.Context, hdr *Headers) error {
	if v.Store == nil {
		return ErrUnavailable
	}
	maxAge, skew := v.window()
	fresh, err := v.Store.Record(ctx, hdr.Hotkey, hdr.Nonce, hdr.SignedAt().Add(maxAge+skew))
	if err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	if !fresh {
		return refuse(KindReplayed, "this request was already accepted; sign a fresh nonce for every attempt")
	}
	return nil
}
