package btauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

type callerKey struct{}

// WithCaller returns ctx carrying c.
func WithCaller(ctx context.Context, c *Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

// CallerFrom returns the authenticated sender Middleware put on ctx.
func CallerFrom(ctx context.Context) (*Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(*Caller)
	return c, ok && c != nil
}

// DefaultMaxBodyBytes bounds the body Middleware reads to hash it.
const DefaultMaxBodyBytes int64 = 16 << 20

// ErrBodyTooLarge means the body exceeded MaxBodyBytes.
var ErrBodyTooLarge = errors.New("btauth: request body too large")

// MiddlewareOptions configures Middleware.
type MiddlewareOptions struct {
	// OnError writes the refusal. The default writes JSON
	// {"error": <kind>, "message": <message>} with 401 for a refusal, 413
	// for ErrBodyTooLarge and 503 for ErrUnavailable or another failure.
	OnError func(w http.ResponseWriter, r *http.Request, err error)
	// MaxBodyBytes defaults to DefaultMaxBodyBytes.
	MaxBodyBytes int64
	// Optional passes requests without any X-Bittensor-Version header
	// through unauthenticated, so the route can accept other credentials.
	// A request that claims btauth/1 is always verified.
	Optional bool
}

// Middleware verifies btauth/1 on every request and puts the Caller on the
// request context (CallerFrom). It sheds traffic in order: headers, receiver
// and freshness are checked before the body is read or any per-hotkey
// state is touched. The handler sees the original body bytes.
func Middleware(v *Verifier, opts MiddlewareOptions) func(http.Handler) http.Handler {
	onError := opts.OnError
	if onError == nil {
		onError = WriteError
	}
	limit := opts.MaxBodyBytes
	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if opts.Optional && !Present(r.Header) {
				next.ServeHTTP(w, r)
				return
			}
			caller, body, err := verifyHTTP(r.Context(), v, r, limit)
			if err != nil {
				onError(w, r, err)
				return
			}
			r = r.WithContext(WithCaller(r.Context(), caller))
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			next.ServeHTTP(w, r)
		})
	}
}

// VerifyHTTP verifies r in the same order as Middleware and returns the
// caller and the body bytes it read. r.Body is consumed.
func VerifyHTTP(ctx context.Context, v *Verifier, r *http.Request, maxBodyBytes int64) (*Caller, []byte, error) {
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxBodyBytes
	}
	return verifyHTTP(ctx, v, r, maxBodyBytes)
}

func verifyHTTP(ctx context.Context, v *Verifier, r *http.Request, limit int64) (*Caller, []byte, error) {
	hdr, err := Parse(r.Header)
	if err != nil {
		return nil, nil, err
	}
	if err := v.CheckHeaders(hdr); err != nil {
		return nil, nil, err
	}
	if err := v.CheckScheme(ctx, hdr); err != nil {
		return nil, nil, err
	}
	var body []byte
	if r.Body != nil {
		body, err = io.ReadAll(io.LimitReader(r.Body, limit+1))
		_ = r.Body.Close()
		if err != nil {
			return nil, nil, err
		}
		if int64(len(body)) > limit {
			return nil, nil, ErrBodyTooLarge
		}
	}
	req := Request{Header: r.Header, Method: r.Method, Target: RequestTarget(r), Body: body}
	if err := VerifySignature(req, hdr); err != nil {
		return nil, nil, err
	}
	if err := v.RecordNonce(ctx, hdr); err != nil {
		return nil, nil, err
	}
	return hdr.caller(), body, nil
}

// WriteError is the default refusal writer.
func WriteError(w http.ResponseWriter, _ *http.Request, err error) {
	status, kind, msg := http.StatusServiceUnavailable, "unavailable", "authentication is temporarily unavailable; retry"
	var e *Error
	switch {
	case errors.As(err, &e):
		status, kind, msg = http.StatusUnauthorized, string(e.Kind), e.Message
	case errors.Is(err, ErrBodyTooLarge):
		status, kind, msg = http.StatusRequestEntityTooLarge, "body_too_large", "the request body is too large"
	}
	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `btauth/1`)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": kind, "message": msg})
}
