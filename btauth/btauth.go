// Package btauth implements Bittensor's btauth/1 hotkey-signed HTTP
// requests (bt.http_auth in the Python SDK): a signer, a verifier that runs
// the normative checks in order, a replay store, net/http middleware and an
// http.RoundTripper.
//
// Under the Gamma Integration Standard V1.3 the signing hotkey is the
// customer's whole account at a service: no API key and no sign-up.
//
// The wire format is specified in the subtensor "Signed requests" guide.
// The signature covers the UTF-8 bytes of eight lines joined by "\n" with no
// trailing newline:
//
//	btauth/1
//	<scheme: sr25519 or ed25519>
//	<HTTP method, uppercase>
//	<request target: path plus ?query, exactly as sent>
//	<sha256 of the raw body bytes, lowercase hex>
//	<nonce: unix nanoseconds, decimal>
//	<sender hotkey ss58>
//	<receiver hotkey ss58>
//
// Hashed, ML-DSA and Falcon hotkeys are not supported. Unbound requests
// (no receiver, or "-") are always refused.
package btauth

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/omniaura/gamma-go/keys"
)

// Header names. net/http canonicalizes them, so lookups are
// case-insensitive.
const (
	HeaderVersion   = "X-Bittensor-Version"
	HeaderHotkey    = "X-Bittensor-Hotkey"
	HeaderReceiver  = "X-Bittensor-Receiver"
	HeaderNonce     = "X-Bittensor-Nonce"
	HeaderCrypto    = "X-Bittensor-Crypto"
	HeaderSignature = "X-Bittensor-Signature"
)

// Version is the only X-Bittensor-Version value.
const Version = "1"

// PayloadTag is the first line of every signed payload.
const PayloadTag = "btauth/1"

// Freshness defaults from the guide: a nonce may be at most MaxAge old and
// at most AllowedSkew in the future.
const (
	DefaultMaxAge      = 10 * time.Second
	DefaultAllowedSkew = 2 * time.Second
)

// Payload returns the exact signed bytes. method is uppercased; target,
// bodySHA256, nonce, sender and receiver are used as given.
func Payload(scheme keys.Scheme, method, target, bodySHA256, nonce, sender, receiver string) []byte {
	return []byte(strings.Join([]string{
		PayloadTag, string(scheme), strings.ToUpper(method), target, bodySHA256, nonce, sender, receiver,
	}, "\n"))
}

// BodyHash is the lowercase hex sha256 of body (of no bytes when body is
// nil).
func BodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// RequestTarget is the target of a received request in wire form: the raw
// RequestURI (path plus ?query, percent-encoded as sent), or the URL's
// encoded form for a request built in process (tests, or a server that does
// not record RequestURI). Never decode it: "/a%20b" and "/a b" sign
// differently.
func RequestTarget(r *http.Request) string {
	if r.RequestURI != "" {
		return r.RequestURI
	}
	return r.URL.RequestURI()
}

// Present reports whether a request claims btauth/1 at all, so a server can
// accept other credentials on the same route.
func Present(h http.Header) bool { return len(h.Values(HeaderVersion)) > 0 }
