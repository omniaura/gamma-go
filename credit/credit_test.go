package credit

import (
	"context"
	"errors"
	"testing"

	"github.com/omniaura/gamma-go/chain"
	"github.com/omniaura/gamma-go/ss58"
)

func key(b byte) ss58.PublicKey {
	var k ss58.PublicKey
	k[0] = b
	return k
}

func TestTokensFor(t *testing.T) {
	t.Parallel()
	if got, ok := TokensFor(1_500_000_000, 1_000_000_000); !ok || got != 1_500_000_000 {
		t.Fatalf("$1.50 at 1e9 tokens/$ = %d, %v", got, ok)
	}
	if got, ok := TokensFor(1, 100); ok {
		t.Fatalf("a grant that rounds to zero tokens was accepted: %d", got)
	}
	if _, ok := TokensFor(1<<63, 1<<40); ok {
		t.Fatal("an overflowing grant was accepted")
	}
	if _, ok := TokensFor(5, 0); ok {
		t.Fatal("a zero rate was accepted")
	}
}

func TestCumulativeTokensCarriesFractions(t *testing.T) {
	t.Parallel()
	// At 1000 tokens per dollar, three credits of 1.5 tokens each:
	// per-credit flooring gives 1+1+1 = 3, cumulative gives 1+2+1 = 4.
	const rate = 1_000
	totals := []uint64{0, 1_500_000, 3_000_000, 4_500_000}
	var sum int64
	for i := 1; i < len(totals); i++ {
		got, ok := CumulativeTokens(totals[i], totals[i-1], rate)
		if !ok {
			t.Fatalf("step %d: not a grant", i)
		}
		sum += got
	}
	if sum != 4 {
		t.Fatalf("cumulative tokens = %d, want 4", sum)
	}
	if got, ok := CumulativeTokens(1_000_100, 1_000_000, rate); ok || got != 0 {
		t.Fatalf("sub-token growth = %d, %v", got, ok)
	}
	if _, ok := CumulativeTokens(5, 5, rate); ok {
		t.Fatal("no growth was a grant")
	}
	if _, ok := CumulativeTokens(5, 0, 0); ok {
		t.Fatal("a zero rate was a grant")
	}
}

func TestTokensOwedTellsRefusalsApart(t *testing.T) {
	t.Parallel()
	const rate = 1_000
	cases := []struct {
		name            string
		err             error
		total, credited uint64
		rate            int64
		want            int64
	}{
		{name: "whole tokens", total: 3_000_000, credited: 1_500_000, rate: rate, want: 2},
		{name: "sub-token growth waits", total: 1_000_100, credited: 1_000_000, rate: rate, want: 0},
		{name: "no growth", total: 5, credited: 5, rate: rate, want: 0},
		{name: "total below credited", total: 4, credited: 5, rate: rate, err: ErrTotalShrank},
		{name: "zero rate", total: 5, credited: 0, rate: 0, err: ErrInvalidRate},
		{name: "negative rate", total: 5, credited: 0, rate: -1, err: ErrInvalidRate},
		{name: "overflow", total: 1 << 63, credited: 0, rate: 1 << 40, err: ErrTokensOverflow},
		{name: "largest int64", total: 1<<63 - 1, credited: 0, rate: chain.UnitsPerGamma, want: 1<<63 - 1},
	}
	for _, c := range cases {
		got, err := TokensOwed(c.total, c.credited, c.rate)
		if !errors.Is(err, c.err) || got != c.want {
			t.Errorf("%s: TokensOwed = %d, %v; want %d, %v", c.name, got, err, c.want, c.err)
		}
		// CumulativeTokens agrees: a grant exactly when TokensOwed owes a
		// positive amount.
		cum, ok := CumulativeTokens(c.total, c.credited, c.rate)
		if wantOK := c.err == nil && c.want > 0; ok != wantOK || (ok && cum != c.want) || (!ok && cum != 0) {
			t.Errorf("%s: CumulativeTokens = %d, %v", c.name, cum, ok)
		}
	}
}

func TestUnitsForTokensAndGrowth(t *testing.T) {
	t.Parallel()
	if got := UnitsForTokens(3, 2); got != 1_500_000_000 {
		t.Errorf("UnitsForTokens(3, 2) = %d", got)
	}
	if got := UnitsForTokens(1, 3); got != 333_333_333 {
		t.Errorf("UnitsForTokens(1, 3) = %d", got)
	}
	if UnitsForTokens(-5, 10) != 0 || UnitsForTokens(5, 0) != 0 {
		t.Error("non-positive balance or rate must be zero")
	}
	if u, ok := Growth(10, 4); !ok || u != 6 {
		t.Error("growth")
	}
	if _, ok := Growth(3, 4); ok {
		t.Error("a shrinking total was growth")
	}
}

func TestPaymentIDNamesTheCreditedTotal(t *testing.T) {
	t.Parallel()
	k := Key{Netuid: 118, Service: key(1), Hotkey: key(2)}
	a := k.PaymentID(10)
	k2, k3 := k, k
	k2.Counter = 1
	k3.Hotkey = key(3)
	if a == k.PaymentID(11) || a == k2.PaymentID(10) || a == k3.PaymentID(10) || a != k.PaymentID(10) {
		t.Fatal("payment ids collide or are not stable")
	}
}

// fakeChain holds totals per (service, hotkey) and a counter.
type fakeChain struct {
	totals  map[[2]ss58.PublicKey]uint64
	counter uint64
	err     error
}

func (f *fakeChain) FinalizedHead(context.Context) (chain.Head, error) {
	return chain.Head{Hash: "0xab", Number: 7}, f.err
}

func (f *fakeChain) RegisteredSubnetCounter(context.Context, uint16, string) (uint64, error) {
	return f.counter, nil
}

func (f *fakeChain) GammaSpent(_ context.Context, _ uint16, service, hotkey ss58.PublicKey, _ string) (uint64, error) {
	return f.totals[[2]ss58.PublicKey{service, hotkey}], nil
}

func (f *fakeChain) GammaSpentPages(_ context.Context, _ uint16, service ss58.PublicKey, _, _ string, fn func(chain.GammaSpentPage) error) error {
	p := chain.GammaSpentPage{Totals: map[ss58.PublicKey]uint64{}}
	for k, v := range f.totals {
		if k[0] == service {
			p.Totals[k[1]] = v
		}
	}
	if len(p.Totals) == 0 {
		return nil
	}
	return fn(p)
}

func TestScannerCreditsGrowthExactlyOnce(t *testing.T) {
	t.Parallel()
	svcA, svcB := key(0xa), key(0xb)
	alice, bob := key(1), key(2)
	ch := &fakeChain{totals: map[[2]ss58.PublicKey]uint64{
		{svcA, alice}: 1_000_000_000,
		{svcB, alice}: 500_000_000,
		{svcA, bob}:   250_000_000,
	}}
	store := &MemoryStore{}
	s := &Scanner{Chain: ch, Store: store, Netuid: 53, Services: []ss58.PublicKey{svcA, svcB}}
	ctx := context.Background()
	res, err := s.Scan(ctx)
	if err != nil || res.Credits != 3 || res.Units != 1_750_000_000 || res.Totals != 3 || res.Head.Number != 7 {
		t.Fatalf("first scan = %+v, %v", res, err)
	}
	if c, r := store.Balance(alice); c != 1_500_000_000 || r != 1_500_000_000 {
		t.Fatalf("alice = %d/%d", c, r)
	}
	// Rescanning credits nothing: exactly once across restarts.
	if res, err := s.Scan(ctx); err != nil || res.Credits != 0 || res.Units != 0 {
		t.Fatalf("rescan = %+v, %v", res, err)
	}
	// Growth is credited, by the amount grown.
	ch.totals[[2]ss58.PublicKey{svcA, bob}] = 1_250_000_000
	if res, err := s.CreditHotkeys(ctx, []ss58.PublicKey{bob}); err != nil || res.Credits != 1 || res.Units != 1_000_000_000 {
		t.Fatalf("growth = %+v, %v", res, err)
	}
	if !store.Charge(bob, 1_250_000_000) || store.Charge(bob, 1) {
		t.Fatal("charge")
	}
	// Re-registration: the counter grows and totals restart from zero.
	ch.counter = 1
	ch.totals = map[[2]ss58.PublicKey]uint64{{svcA, alice}: 300_000_000}
	if res, err := s.Scan(ctx); err != nil || res.Credits != 1 || res.Units != 300_000_000 || res.Counter != 1 {
		t.Fatalf("after re-registration = %+v, %v", res, err)
	}
	// A total below what was credited for the same counter stops the scan.
	ch.totals[[2]ss58.PublicKey{svcA, alice}] = 1
	if _, err := s.Scan(ctx); !errors.Is(err, ErrTotalShrank) {
		t.Fatalf("shrunk total err = %v", err)
	}
	ch.err = errors.New("rpc down")
	if _, err := s.Scan(ctx); err == nil {
		t.Fatal("chain error swallowed")
	}
}

// racingStore simulates another worker crediting between read and advance.
type racingStore struct{ MemoryStore }

func (r *racingStore) Advance(ctx context.Context, k Key, from, to uint64) error {
	_ = r.MemoryStore.Advance(ctx, k, from, to) // the other worker wins
	return r.MemoryStore.Advance(ctx, k, from, to)
}

func TestScannerConflictGrantsNothingTwice(t *testing.T) {
	t.Parallel()
	ch := &fakeChain{totals: map[[2]ss58.PublicKey]uint64{{key(0xa), key(1)}: 2_000_000_000}}
	store := &racingStore{}
	s := &Scanner{Chain: ch, Store: store, Netuid: 53, Services: []ss58.PublicKey{key(0xa)}}
	res, err := s.Scan(context.Background())
	if err != nil || res.Conflicts != 1 || res.Credits != 0 {
		t.Fatalf("res = %+v %v", res, err)
	}
	if c, _ := store.Balance(key(1)); c != 2_000_000_000 {
		t.Fatalf("credited %d, want exactly once", c)
	}
	if _, err := (&Scanner{}).Scan(context.Background()); err == nil {
		t.Fatal("empty scanner ran")
	}
}

// headChain serves totals per finalized head, advancing to the next head on
// each FinalizedHead call (and staying on the last), as a chain does while
// two scanners run.
type headChain struct {
	heads   []string
	totals  map[string]uint64
	counter map[string]uint64
	calls   int
}

func (h *headChain) FinalizedHead(context.Context) (chain.Head, error) {
	i := min(h.calls, len(h.heads)-1)
	h.calls++
	return chain.Head{Hash: h.heads[i], Number: uint64(i)}, nil
}

func (h *headChain) RegisteredSubnetCounter(_ context.Context, _ uint16, at string) (uint64, error) {
	return h.counter[at], nil
}

func (h *headChain) GammaSpent(_ context.Context, _ uint16, _, _ ss58.PublicKey, at string) (uint64, error) {
	return h.totals[at], nil
}

func (h *headChain) GammaSpentPages(_ context.Context, _ uint16, _ ss58.PublicKey, at, _ string, fn func(chain.GammaSpentPage) error) error {
	return fn(chain.GammaSpentPage{Totals: map[ss58.PublicKey]uint64{key(1): h.totals[at]}})
}

func TestScannerSkipsTotalFromAnOlderHead(t *testing.T) {
	t.Parallel()
	svc, alice := key(0xa), key(1)
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		totals  map[string]uint64
		counter map[string]uint64
		wantErr error
	}{
		// Another scanner credited 900 at the newer head 0x02 after this
		// one read 400 at 0x01; at 0x02 the total has caught up.
		{"caught up", map[string]uint64{"0x01": 400, "0x02": 900}, map[string]uint64{}, nil},
		// The subnet re-registered between the heads: the old counter's
		// key is finished, not shrunk.
		{"counter moved", map[string]uint64{"0x01": 400, "0x02": 0}, map[string]uint64{"0x02": 1}, nil},
		// Still below at the current head: a real shrink.
		{"real shrink", map[string]uint64{"0x01": 400, "0x02": 400}, map[string]uint64{}, ErrTotalShrank},
	} {
		for _, credit := range []string{"scan", "hotkeys"} {
			store := &MemoryStore{}
			k := Key{Netuid: 53, Service: svc, Hotkey: alice}
			if err := store.Advance(ctx, k, 0, 900); err != nil {
				t.Fatal(err)
			}
			ch := &headChain{heads: []string{"0x01", "0x02"}, totals: tc.totals, counter: tc.counter}
			s := &Scanner{Chain: ch, Store: store, Netuid: 53, Services: []ss58.PublicKey{svc}}
			var res Result
			var err error
			if credit == "scan" {
				res, err = s.Scan(ctx)
			} else {
				res, err = s.CreditHotkeys(ctx, []ss58.PublicKey{alice})
			}
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("%s/%s: err = %v, want %v", tc.name, credit, err, tc.wantErr)
			}
			if tc.wantErr == nil && (res.Conflicts != 1 || res.Credits != 0 || res.Units != 0) {
				t.Fatalf("%s/%s: res = %+v, want one conflict and no credit", tc.name, credit, res)
			}
			if c, r := store.Balance(alice); c != 900 || r != 900 {
				t.Fatalf("%s/%s: alice = %d/%d, want exactly the one 900 credit", tc.name, credit, c, r)
			}
		}
	}
}
