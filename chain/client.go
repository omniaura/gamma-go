// Package chain reads Bittensor (subtensor) chain gamma state over plain
// Substrate JSON-RPC: the finalized head, GammaSpent totals, published
// services, subnet gamma switches, deposits, mint quotes and the TAO/USD
// price. It needs no runtime metadata and no SCALE codec library: every
// storage key is built from its pallet and item names and pinned against
// real Finney storage in the tests.
//
// Everything here is a read of public state. Nothing signs, holds a key or
// submits an extrinsic.
//
// Reads take a block hash. A service that credits spends reads at
// FinalizedHead's hash so a reorg cannot unwind what it credited, and makes
// every read of one scan at that same hash.
package chain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Public Finney endpoints. The archive node serves state at old blocks; the
// entrypoint prunes it after a few hundred blocks.
const (
	FinneyEntrypoint = "https://entrypoint-finney.opentensor.ai"
	FinneyArchive    = "https://archive.chain.opentensor.ai"
)

// FinneyGenesis is the Bittensor mainnet genesis hash.
const FinneyGenesis = "0x2f0555cc76fc2840a25a6ea3b9637146806f1f44b090c175ffde2a7e5ab36c03"

const (
	// DefaultTimeout bounds one JSON-RPC call to one endpoint.
	DefaultTimeout = 10 * time.Second
	// DefaultMaxResponseBytes bounds one reply. The largest is a GammaSpent
	// page of KeysPageSize keys with their values, well under 1 MiB.
	DefaultMaxResponseBytes int64 = 4 << 20
	maxRPCErrorMessage            = 256
)

// ErrMalformedReply means a node answered with something that is not the
// expected shape: a bad JSON-RPC envelope, a value of the wrong length, or a
// reply for another block.
var ErrMalformedReply = errors.New("chain: malformed reply")

// RPCError is a JSON-RPC error reply: the node's code and (truncated)
// message.
type RPCError struct {
	Method  string
	Message string
	URL     string
	Code    int
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("chain: %s: rpc error %d: %s", e.Method, e.Code, e.Message)
}

// Options configures a Client.
type Options struct {
	// HTTPClient defaults to a client with Timeout.
	HTTPClient *http.Client
	// URLs are JSON-RPC HTTP endpoints, tried in order. A call that fails on
	// one (transport error, non-2xx, malformed reply or JSON-RPC error) is
	// retried on the next; the endpoint that last answered is tried first
	// next time.
	URLs []string
	// Timeout bounds one call to one endpoint; DefaultTimeout when zero.
	Timeout time.Duration
	// MaxResponseBytes bounds one reply; DefaultMaxResponseBytes when zero.
	MaxResponseBytes int64
}

// Client is a JSON-RPC reader. It is safe for concurrent use.
type Client struct {
	http     *http.Client
	urls     []string
	timeout  time.Duration
	maxBytes int64
	next     atomic.Int64
	id       atomic.Int64
}

// New returns a client over urls with default options.
func New(urls ...string) (*Client, error) { return NewWithOptions(Options{URLs: urls}) }

// NewWithOptions returns a client.
func NewWithOptions(o Options) (*Client, error) {
	if len(o.URLs) == 0 {
		return nil, errors.New("chain: at least one RPC URL is required")
	}
	for _, u := range o.URLs {
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return nil, fmt.Errorf("chain: RPC URL %q must be http(s); websockets are not supported", u)
		}
	}
	c := &Client{urls: append([]string(nil), o.URLs...), http: o.HTTPClient, timeout: o.Timeout, maxBytes: o.MaxResponseBytes}
	if c.timeout <= 0 {
		c.timeout = DefaultTimeout
	}
	if c.http == nil {
		c.http = &http.Client{}
	}
	if c.maxBytes <= 0 {
		c.maxBytes = DefaultMaxResponseBytes
	}
	return c, nil
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  []any  `json:"params"`
	ID      int64  `json:"id"`
}

type rpcResponse struct {
	Error *struct {
		Message string `json:"message"`
		Code    int    `json:"code"`
	} `json:"error"`
	Result json.RawMessage `json:"result"`
}

// Call sends one JSON-RPC request and returns its raw result, falling back
// across endpoints. A JSON null result is returned as "null".
func (c *Client) Call(ctx context.Context, method string, params ...any) (json.RawMessage, error) {
	if params == nil {
		params = []any{}
	}
	start := int(c.next.Load())
	var errs []error
	for i := range c.urls {
		idx := (start + i) % len(c.urls)
		raw, err := c.callOne(ctx, c.urls[idx], method, params)
		if err == nil {
			c.next.Store(int64(idx))
			return raw, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		errs = append(errs, err)
	}
	if len(errs) == 1 {
		return nil, errs[0]
	}
	return nil, errors.Join(errs...)
}

func (c *Client) callOne(ctx context.Context, url, method string, params []any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	body, err := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: c.id.Add(1), Method: method, Params: params})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	rsp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("chain: %s: %w", method, err)
	}
	defer func() { _ = rsp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(rsp.Body, c.maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("chain: %s: %w", method, err)
	}
	if int64(len(data)) > c.maxBytes {
		return nil, fmt.Errorf("chain: %s: reply over %d bytes: %w", method, c.maxBytes, ErrMalformedReply)
	}
	if rsp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("chain: %s: HTTP %d", method, rsp.StatusCode)
	}
	var out rpcResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("chain: %s: %w", method, ErrMalformedReply)
	}
	if out.Error != nil {
		return nil, &RPCError{Method: method, Code: out.Error.Code, Message: truncateUTF8(out.Error.Message, maxRPCErrorMessage), URL: url}
	}
	if len(bytes.TrimSpace(out.Result)) == 0 {
		return nil, fmt.Errorf("chain: %s: no result: %w", method, ErrMalformedReply)
	}
	return out.Result, nil
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
