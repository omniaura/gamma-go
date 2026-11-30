package chain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/omniaura/gamma-go/ss58"
)

// testdata/finney-9613436.json was read from finalized Finney block
// 9,613,436 (spec 497) on 2026-11-29 by scripts/fetch_golden.py, which
// builds storage keys with its own xxh64 and blake2b, independently of this
// package. The GammaSpent key and deposit bytes also match the values a
// separate substrate-interface read produced.
type fixture struct {
	Block            string             `json:"block"`
	Header           string             `json:"header"`
	Keys             map[string]string  `json:"keys"`
	Values           map[string]*string `json:"values"`
	Services53Keys   []string           `json:"services53_keys"`
	Services53Values []queryStorageSet  `json:"services53_values"`
	SpentKeys        []string           `json:"spent_keys"`
	SpentValues      []queryStorageSet  `json:"spent_values"`
	Deposit          string             `json:"deposit"`
	SimMint53        string             `json:"sim_mint_53_1tao"`
	SimMint118       string             `json:"sim_mint_118_1tao"`
	SimMintStake53   string             `json:"sim_mint_stake_53"`
}

type queryStorageSet struct {
	Block   string       `json:"block"`
	Changes [][2]*string `json:"changes"`
}

const (
	engy    = "5DXSBCCKH5ENuyHFNaAvtaMfbhEEWpjSJB4rzc4mJfsc1uvJ" // SN53's published service hotkey
	spender = "5DqzoP5g4xXkdfc7cxZhLJtmCvJayfXjcfYZvn9qvozATCiz" // has spent there; deposit empty
)

func load(t *testing.T) *fixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/finney-9613436.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return &f
}

func TestStorageKeysMatchFinney(t *testing.T) {
	t.Parallel()
	f := load(t)
	service, hotkey := ss58.MustDecode(engy), ss58.MustDecode(spender)
	got := map[string][]byte{
		"TaoUsdPrice":                 TaoUsdPriceKey(),
		"TaoUsdPriceOracle":           TaoUsdPriceOracleKey(),
		"SubnetGammaEnabled(53)":      SubnetGammaEnabledKey(53),
		"SubnetGammaEnabled(118)":     SubnetGammaEnabledKey(118),
		"RegisteredSubnetCounter(53)": RegisteredSubnetCounterKey(53),
		"Services(53,engy)":           ServicesKey(53, service),
		"GammaSpent(53,engy,spender)": GammaSpentKey(53, service, hotkey),
	}
	for name, want := range f.Keys {
		if hex0x(got[name]) != want {
			t.Errorf("%s =\n %s\nwant\n %s", name, hex0x(got[name]), want)
		}
	}
	if len(got) != len(f.Keys) {
		t.Fatalf("checked %d of %d keys", len(got), len(f.Keys))
	}
	// Keys the backend pinned from a separate substrate-interface read.
	for name, tc := range map[string]struct{ got, want string }{
		"SubnetOwnerHotkey(118)": {hex0x(SubnetOwnerHotkeyKey(118)), "0x658faa385070e074c85bf6b568cf055568b7553499633fe05caf4d8a51aefe5c7600"},
		"GammaSpent(53,engy,·)":  {hex0x(GammaSpentPrefixKey(53, service)), "0x658faa385070e074c85bf6b568cf0555958e86927966026dd71e9509d19ea6ce3500cbf11f9e4b106df874e4fa324b773b88409f12e1df4fc508c018f2201f750fcced062bc4e34b23f657f4cee7298dad19"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %s, want %s", name, tc.got, tc.want)
		}
	}
	for _, k := range f.SpentKeys {
		if _, ok := keyAccount(k, len(GammaSpentPrefixKey(53, service))); !ok {
			t.Errorf("real GammaSpent key %s did not decode", k)
		}
	}
}

// fakeNode answers from the fixture, as an archive node at the golden block.
type fakeNode struct {
	t       *testing.T
	f       *fixture
	storage map[string]*string
	keys    []string
	calls   map[string]*atomic.Int32
}

func newFakeNode(t *testing.T, f *fixture) *fakeNode {
	n := &fakeNode{t: t, f: f, storage: map[string]*string{}, calls: map[string]*atomic.Int32{}}
	for name, k := range f.Keys {
		n.storage[k] = f.Values[name]
	}
	for _, set := range append(f.Services53Values, f.SpentValues...) {
		for _, ch := range set.Changes {
			n.storage[*ch[0]] = ch[1]
		}
	}
	n.keys = append(append([]string{}, f.SpentKeys...), f.Services53Keys...)
	slices.Sort(n.keys)
	for _, m := range []string{"chain_getFinalizedHead", "chain_getHeader", "state_getStorage", "state_getKeysPaged", "state_queryStorageAt", "state_call"} {
		n.calls[m] = &atomic.Int32{}
	}
	return n
}

func (n *fakeNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req struct {
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		n.t.Errorf("bad request %s", body)
		return
	}
	str := func(i int) string {
		var s string
		_ = json.Unmarshal(req.Params[i], &s)
		return s
	}
	reply := func(v any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": v})
	}
	if c, ok := n.calls[req.Method]; ok {
		c.Add(1)
	}
	if req.Method != "chain_getFinalizedHead" && req.Method != "state_queryStorageAt" {
		if at := str(len(req.Params) - 1); at != n.f.Block {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": 4003, "message": "UnknownBlock: State already discarded"}})
			return
		}
	}
	switch req.Method {
	case "chain_getFinalizedHead":
		reply(n.f.Block)
	case "chain_getHeader":
		reply(map[string]string{"number": n.f.Header})
	case "state_getStorage":
		reply(n.storage[str(0)])
	case "state_getKeysPaged":
		prefix := str(0)
		var count int
		_ = json.Unmarshal(req.Params[1], &count)
		var start *string
		_ = json.Unmarshal(req.Params[2], &start)
		var out []string
		for _, k := range n.keys {
			if strings.HasPrefix(k, prefix) && (start == nil || k > *start) && len(out) < count {
				out = append(out, k)
			}
		}
		reply(out)
	case "state_queryStorageAt":
		var keys []string
		_ = json.Unmarshal(req.Params[0], &keys)
		changes := [][2]any{}
		for _, k := range keys {
			changes = append(changes, [2]any{k, n.storage[k]})
		}
		reply([]map[string]any{{"block": str(1), "changes": changes}})
	case "state_call":
		method, args := str(0), str(1)
		switch {
		case method == "GammaRuntimeApi_get_gamma_deposit" && args == "0x3500"+strings.TrimPrefix(ss58.MustDecode(spender).Hex(), "0x"):
			reply(n.f.Deposit)
		default:
			reply(nil)
		}
	default:
		n.t.Errorf("unexpected method %s", req.Method)
	}
}

func client(t *testing.T, urls ...string) *Client {
	t.Helper()
	c, err := New(urls...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReadsAgainstFinneyFixture(t *testing.T) {
	t.Parallel()
	f := load(t)
	node := newFakeNode(t, f)
	srv := httptest.NewServer(node)
	defer srv.Close()
	c := client(t, srv.URL)
	ctx := context.Background()
	service, hotkey := ss58.MustDecode(engy), ss58.MustDecode(spender)

	head, err := c.FinalizedHead(ctx)
	if err != nil || head.Hash != f.Block || head.Number != 9_613_436 {
		t.Fatalf("head = %+v, %v", head, err)
	}
	at := head.Hash
	spent, err := c.GammaSpent(ctx, 53, service, hotkey, at)
	if err != nil || spent != 0x8111826d {
		t.Fatalf("GammaSpent = %d, %v", spent, err)
	}
	if on, err := c.SubnetGammaEnabled(ctx, 53, at); err != nil || !on {
		t.Fatalf("SN53 gamma = %v, %v", on, err)
	}
	if on, err := c.SubnetGammaEnabled(ctx, 118, at); err != nil || on {
		t.Fatalf("SN118 gamma = %v, %v", on, err)
	}
	if n, err := c.RegisteredSubnetCounter(ctx, 53, at); err != nil || n != 0 {
		t.Fatalf("counter = %d, %v", n, err)
	}
	url, found, err := c.ServiceURL(ctx, 53, service, at)
	if err != nil || !found || url != "https://engy.ai/services.json" {
		t.Fatalf("ServiceURL = %q %v %v", url, found, err)
	}
	if _, found, err := c.ServiceURL(ctx, 53, hotkey, at); err != nil || found {
		t.Fatalf("unpublished hotkey = %v %v", found, err)
	}
	svcs, err := c.Services(ctx, 53, at)
	if err != nil || len(svcs) != 1 || svcs[0].Hotkey != service || svcs[0].URL != "https://engy.ai/services.json" {
		t.Fatalf("Services = %+v, %v", svcs, err)
	}
	totals, err := c.GammaSpentByHotkey(ctx, 53, service, at)
	if err != nil || len(totals) != len(f.SpentKeys) || totals[hotkey] != spent {
		t.Fatalf("GammaSpentByHotkey = %d totals, %v", len(totals), err)
	}
	price, found, err := c.TaoUsdPrice(ctx, at)
	if err != nil || !found {
		t.Fatalf("TaoUsdPrice: %v %v", found, err)
	}
	if price.Accepted != 0x2aa0525ff1 || price.Feed != 0x2aa84b92e0 || price.FedAt != 0x92b069 {
		t.Fatalf("price = %+v", price)
	}
	dep, found, err := c.GammaDeposit(ctx, 53, hotkey, at)
	if err != nil || !found || dep.Balance != 0 || dep.Coldkey.Hex() != "0xfc2900d155e66f66fac90a95059e272442a0206f3f706c287fc3d1be099a3f5f" {
		t.Fatalf("deposit = %+v %v %v", dep, found, err)
	}
	// A pruned block is an RPC error, not a zero.
	if _, err := c.GammaSpent(ctx, 53, service, hotkey, "0x"+strings.Repeat("ab", 32)); !errors.As(err, new(*RPCError)) {
		t.Fatalf("pruned block err = %v", err)
	}
}

func TestTaoUsdPriceAcceptedAt(t *testing.T) {
	t.Parallel()
	f := load(t)
	raw, _ := hex.DecodeString(strings.TrimPrefix(*f.Values["TaoUsdPrice"], "0x"))
	p, err := DecodeTaoUsdPrice(raw)
	if err != nil {
		t.Fatal(err)
	}
	// 19 blocks after the feed: accepted + 19*ceil(accepted*66000/1e9),
	// capped at the feed (tao_usd_price_at).
	step := (p.Accepted*TaoUsdPriceMaxStepPPB + 999_999_999) / 1_000_000_000
	want := min(p.Accepted+19*step, p.Feed)
	if got := p.AcceptedAt(9_613_436); got != want || got <= p.Accepted {
		t.Fatalf("AcceptedAt = %d, want %d", got, want)
	}
	if p.AcceptedAt(p.FedAt) != p.Accepted || p.AcceptedAt(p.FedAt+1_000_000) != p.Feed {
		t.Fatal("bounds")
	}
	if !p.Fresh(9_613_436) || !p.Fresh(p.FedAt+300) || p.Fresh(p.FedAt+301) {
		t.Fatal("freshness")
	}
	if _, err := DecodeTaoUsdPrice(raw[:23]); !errors.Is(err, ErrMalformedReply) {
		t.Fatal("truncated price accepted")
	}
}

func TestDecodeGolden(t *testing.T) {
	t.Parallel()
	f := load(t)
	b := func(s string) []byte { x, _ := hex.DecodeString(strings.TrimPrefix(s, "0x")); return x }
	raw := b(f.Deposit)
	d, found, err := DecodeGammaDepositInfo(raw)
	if err != nil || !found || d.Netuid != 53 || d.Hotkey != ss58.MustDecode(spender) || d.DailySpendCap != nil {
		t.Fatalf("deposit = %+v %v %v", d, found, err)
	}
	if _, found, err := DecodeGammaDepositInfo([]byte{0}); found || err != nil {
		t.Fatal("None")
	}
	capped := append([]byte{}, raw[:1+2+32+32]...)
	capped = append(capped, le64(3_000_000_000)...)
	capped = append(capped, 1)
	capped = append(capped, le64(20_000_000_000)...)
	capped = append(capped, le64(5_000_000_000)...)
	capped = append(capped, le64(7)...)
	capped = append(capped, le64(5_000_000_000)...)
	d, found, err = DecodeGammaDepositInfo(capped)
	if err != nil || !found || d.Balance != 3_000_000_000 || d.DailySpendCap == nil || *d.DailySpendCap != 20_000_000_000 || d.Spendable != 5_000_000_000 {
		t.Fatalf("capped = %+v %v", d, err)
	}
	if _, _, err := DecodeGammaDepositInfo(capped[:len(capped)-1]); err == nil {
		t.Fatal("truncated deposit accepted")
	}

	q, err := DecodeMintQuote(b(f.SimMint53))
	if err != nil || q.AlphaBurned != 0x92f85bd66 || q.TaoValueRao != 0x3b9288b2 || q.GammaUnits != 0x2aa26323c6 {
		t.Fatalf("quote = %+v %v", q, err)
	}
	s, err := DecodeMintQuote(b(f.SimMintStake53))
	if err != nil || s.AlphaBurned != 10_000_000_000 || s.GammaUnits == 0 {
		t.Fatalf("stake quote = %+v %v", s, err)
	}
	var refused *MintRefusedError
	if _, err := DecodeMintQuote(b(f.SimMint118)); !errors.As(err, &refused) {
		t.Fatalf("SN118 quote err = %v", err)
	}
	if _, err := DecodeMintQuote(b(f.SimMint53)[:10]); !errors.Is(err, ErrMalformedReply) {
		t.Fatal("truncated quote accepted")
	}
	url, err := DecodeServiceInfo(b(*f.Values["Services(53,engy)"]))
	if err != nil || url != "https://engy.ai/services.json" {
		t.Fatalf("service = %q %v", url, err)
	}
	if _, err := DecodeServiceInfo(b(*f.Values["Services(53,engy)"])[:10]); err == nil {
		t.Fatal("truncated service accepted")
	}
	if url, _ := DecodeServiceInfo([]byte{2 << 2, 0xff, 0xfe}); url != "0xfffe" {
		t.Fatalf("binary url = %q", url)
	}
}

func le64(v uint64) []byte {
	b := make([]byte, 8)
	for i := range b {
		b[i] = byte(v >> (8 * i))
	}
	return b
}

func TestCompact(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   []byte
		want uint64
		used int
	}{
		{[]byte{0x00}, 0, 1}, {[]byte{0xfc}, 63, 1}, {[]byte{0x01, 0x01}, 64, 2},
		{[]byte{0xfe, 0xff, 0x03, 0x00}, 0xffff, 4}, {[]byte{0x03, 0, 0, 0, 0x40}, 1 << 30, 5},
	} {
		got, used, err := decodeCompact(tc.in)
		if err != nil || got != tc.want || used != tc.used {
			t.Errorf("%x = %d/%d %v", tc.in, got, used, err)
		}
	}
	if _, _, err := decodeCompact([]byte{0x01}); err == nil {
		t.Fatal("short compact accepted")
	}
}

func TestPagingManyKeysAndGaps(t *testing.T) {
	t.Parallel()
	f := load(t)
	node := newFakeNode(t, f)
	service := ss58.MustDecode(engy)
	for i := range KeysPageSize + 5 {
		var pub ss58.PublicKey
		pub[0], pub[1], pub[31] = byte(i), byte(i>>8), 0xee
		k := hex0x(GammaSpentKey(53, service, pub))
		v := "0x0100000000000000"
		node.keys = append(node.keys, k)
		node.storage[k] = &v
	}
	slices.Sort(node.keys)
	srv := httptest.NewServer(node)
	defer srv.Close()
	c := client(t, srv.URL)
	var pages int
	var last string
	err := c.GammaSpentPages(context.Background(), 53, service, f.Block, "", func(p GammaSpentPage) error {
		pages++
		last = p.LastKey
		return nil
	})
	if err != nil || pages != 2 || node.calls["state_getKeysPaged"].Load() != 2 {
		t.Fatalf("pages = %d calls = %d err = %v", pages, node.calls["state_getKeysPaged"].Load(), err)
	}
	// Resume after the last key: nothing left.
	err = c.GammaSpentPages(context.Background(), 53, service, f.Block, last, func(GammaSpentPage) error {
		t.Fatal("page after the end")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Stop early.
	pages = 0
	_ = c.GammaSpentPages(context.Background(), 53, service, f.Block, "", func(GammaSpentPage) error { pages++; return ErrStopPaging })
	if pages != 1 {
		t.Fatalf("stop: %d pages", pages)
	}
	if err := c.GammaSpentPages(context.Background(), 53, service, f.Block, "0x00", nil); err == nil {
		t.Fatal("resume key outside the prefix accepted")
	}
	// A listed key with no value is a bad reply, never a zero total.
	node.storage[f.SpentKeys[0]] = nil
	if _, err := c.GammaSpentByHotkey(context.Background(), 53, service, f.Block); !errors.Is(err, ErrMalformedReply) {
		t.Fatalf("gap err = %v", err)
	}
}

func TestStuckPagerAndOtherBlock(t *testing.T) {
	t.Parallel()
	f := load(t)
	service := ss58.MustDecode(engy)
	page := make([]string, KeysPageSize)
	for i := range page {
		var pub ss58.PublicKey
		pub[0], pub[1] = byte(i>>8), byte(i)
		page[i] = hex0x(GammaSpentKey(53, service, pub))
	}
	slices.Sort(page)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(body, &req)
		var result any
		switch req.Method {
		case "state_getKeysPaged":
			calls.Add(1)
			result = page
		case "state_queryStorageAt":
			var keys []string
			_ = json.Unmarshal(req.Params[0], &keys)
			changes := [][2]any{}
			for _, k := range keys {
				changes = append(changes, [2]any{k, "0x0100000000000000"})
			}
			var at string
			_ = json.Unmarshal(req.Params[1], &at)
			result = []map[string]any{{"block": at, "changes": changes}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
	}))
	defer srv.Close()
	c := client(t, srv.URL)
	if _, err := c.GammaSpentByHotkey(context.Background(), 53, service, f.Block); !errors.Is(err, ErrPagingStuck) || calls.Load() != 2 {
		t.Fatalf("stuck: err=%v after %d pages", err, calls.Load())
	}
	// queryStorageAt must answer for the block asked.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": []map[string]any{{"block": "0x" + strings.Repeat("cd", 32), "changes": [][2]any{}}}})
	}))
	defer other.Close()
	if _, err := client(t, other.URL).queryStorageAt(context.Background(), page[:1], f.Block); !errors.Is(err, ErrMalformedReply) {
		t.Fatalf("other block err = %v", err)
	}
}

func TestFallbackAcrossURLs(t *testing.T) {
	t.Parallel()
	f := load(t)
	good := httptest.NewServer(newFakeNode(t, f))
	defer good.Close()
	var downHits, rpcHits atomic.Int32
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		downHits.Add(1)
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}))
	defer down.Close()
	pruned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rpcHits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": 4003, "message": "State already discarded"}})
	}))
	defer pruned.Close()

	c := client(t, down.URL, pruned.URL, good.URL)
	ctx := context.Background()
	head, err := c.FinalizedHead(ctx)
	if err != nil || head.Number != 9_613_436 {
		t.Fatalf("head via fallback = %+v %v", head, err)
	}
	if downHits.Load() != 1 || rpcHits.Load() != 1 {
		t.Fatalf("hits down=%d pruned=%d", downHits.Load(), rpcHits.Load())
	}
	// The endpoint that answered is tried first next time.
	if _, err := c.GammaSpent(ctx, 53, ss58.MustDecode(engy), ss58.MustDecode(spender), head.Hash); err != nil {
		t.Fatal(err)
	}
	if downHits.Load() != 1 || rpcHits.Load() != 1 {
		t.Fatalf("not sticky: down=%d pruned=%d", downHits.Load(), rpcHits.Load())
	}
	// Every endpoint failing reports each failure.
	_, err = client(t, down.URL, pruned.URL).FinalizedHead(ctx)
	var rpcErr *RPCError
	if err == nil || !errors.As(err, &rpcErr) || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("all down err = %v", err)
	}
	// Cancellation stops the fallback.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.FinalizedHead(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled err = %v", err)
	}
	if _, err := New(); err == nil {
		t.Fatal("no URLs accepted")
	}
	if _, err := New("wss://entrypoint-finney.opentensor.ai"); err == nil {
		t.Fatal("websocket URL accepted")
	}
}

func TestResponseLimit(t *testing.T) {
	t.Parallel()
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"0x` + strings.Repeat("00", 600) + `"}`))
	}))
	defer big.Close()
	c, _ := NewWithOptions(Options{URLs: []string{big.URL}, MaxResponseBytes: 1000})
	if _, _, err := c.Storage(context.Background(), []byte{1}, "0x"+strings.Repeat("ab", 32)); !errors.Is(err, ErrMalformedReply) {
		t.Fatalf("oversized reply err = %v", err)
	}
}

func TestSubnetOwnerHotkeyAbsent(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": nil})
	}))
	defer srv.Close()
	if _, err := client(t, srv.URL).SubnetOwnerHotkey(context.Background(), 999, "0x"+strings.Repeat("ab", 32)); !errors.Is(err, ErrSubnetAbsent) {
		t.Fatalf("err = %v", err)
	}
}
