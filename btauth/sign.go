package btauth

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/omniaura/gamma-go/keys"
	"github.com/omniaura/gamma-go/ss58"
)

// ErrNoReceiver means a request was about to be signed without a receiver.
// Unbound requests are refused by every conforming server.
var ErrNoReceiver = errors.New("btauth: a receiver hotkey is required")

var (
	nonceMu   sync.Mutex
	lastNonce int64
)

// NextNonce returns the current unix time in nanoseconds, strictly greater
// than any value it returned before in this process, so two signatures in
// the same clock tick never share a nonce.
func NextNonce() int64 {
	n := time.Now().UnixNano()
	nonceMu.Lock()
	defer nonceMu.Unlock()
	if n <= lastNonce {
		n = lastNonce + 1
	}
	lastNonce = n
	return n
}

// Input is one request attempt to sign.
type Input struct {
	Method string
	// Target is the request target exactly as it will be sent: path plus
	// ?query, percent-encoded (url.URL.RequestURI()).
	Target string
	// Body is the exact bytes that will be sent.
	Body []byte
	// Receiver is the service hotkey (SS58).
	Receiver string
	// Nonce, when not zero, overrides the fresh nonce (golden vectors).
	// Production callers leave it zero: every attempt needs a new one.
	Nonce int64
}

// Sign returns the btauth/1 headers for one attempt. Call it again for any
// retry, even of an identical body.
func Sign(s keys.Signer, in Input) (http.Header, error) {
	if in.Receiver == "" || in.Receiver == "-" {
		return nil, ErrNoReceiver
	}
	if _, _, err := ss58.Decode(in.Receiver); err != nil {
		return nil, fmt.Errorf("btauth: receiver: %w", err)
	}
	scheme := s.Scheme()
	if scheme != keys.Sr25519 && scheme != keys.Ed25519 {
		return nil, fmt.Errorf("btauth: cannot sign with scheme %q", scheme)
	}
	nonce := in.Nonce
	if nonce == 0 {
		nonce = NextNonce()
	}
	n := strconv.FormatInt(nonce, 10)
	sig, err := s.Sign(Payload(scheme, in.Method, in.Target, BodyHash(in.Body), n, s.Address(), in.Receiver))
	if err != nil {
		return nil, fmt.Errorf("btauth: sign: %w", err)
	}
	h := http.Header{}
	h.Set(HeaderVersion, Version)
	h.Set(HeaderHotkey, s.Address())
	h.Set(HeaderReceiver, in.Receiver)
	h.Set(HeaderNonce, n)
	if scheme == keys.Ed25519 {
		h.Set(HeaderCrypto, string(keys.Ed25519))
	}
	h.Set(HeaderSignature, "0x"+fmt.Sprintf("%x", sig))
	return h, nil
}

// SignRequest signs r in place for receiver, reading its body and putting
// an identical one back. The target is r.URL.RequestURI(), the path plus
// query that net/http's client sends to an origin server. Through a forward
// proxy the client sends the absolute form instead; RequestTarget reduces
// that back to the same path plus query on the server.
func SignRequest(s keys.Signer, r *http.Request, receiver string) error {
	body, err := takeBody(r)
	if err != nil {
		return err
	}
	h, err := Sign(s, Input{Method: r.Method, Target: r.URL.RequestURI(), Body: body, Receiver: receiver})
	if err != nil {
		return err
	}
	// Sign sets HeaderCrypto only for ed25519, so drop a stale one left by
	// an earlier signature before merging, or an sr25519 re-sign would be
	// verified as ed25519.
	r.Header.Del(HeaderCrypto)
	for k, v := range h {
		r.Header[k] = v
	}
	return nil
}

// takeBody reads r's body and replaces it (and GetBody) with the same bytes.
func takeBody(r *http.Request) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	var body []byte
	var err error
	if r.GetBody != nil {
		rc, gerr := r.GetBody()
		if gerr != nil {
			return nil, gerr
		}
		body, err = io.ReadAll(rc)
		_ = rc.Close()
		_ = r.Body.Close()
	} else {
		body, err = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("btauth: read body: %w", err)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	r.ContentLength = int64(len(body))
	return body, nil
}

// Transport is an http.RoundTripper that signs every request with Signer
// for Receiver. Each round trip gets a fresh nonce, so an application-level
// retry through the same client is signed anew. A transport that resends a
// request it already sent (a connection-level retry below this one) resends
// the old nonce and is refused as a replay: retry at the application level.
type Transport struct {
	// Base defaults to http.DefaultTransport.
	Base     http.RoundTripper
	Signer   keys.Signer
	Receiver string
}

// RoundTrip implements http.RoundTripper. It does not modify req.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if t.Signer == nil {
		// RoundTrip must close the body even when it returns an error.
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errors.New("btauth: Transport has no Signer")
	}
	r := req.Clone(req.Context())
	if err := SignRequest(t.Signer, r, t.Receiver); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	return base.RoundTrip(r)
}

// Client returns an *http.Client whose requests are signed by s for
// receiver.
func Client(s keys.Signer, receiver string) *http.Client {
	return &http.Client{Transport: &Transport{Signer: s, Receiver: receiver}}
}
