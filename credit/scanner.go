package credit

import (
	"context"
	"errors"
	"sync"

	"github.com/omniaura/gamma-go/chain"
	"github.com/omniaura/gamma-go/ss58"
)

// Chain is the part of *chain.Client a Scanner reads.
type Chain interface {
	FinalizedHead(ctx context.Context) (chain.Head, error)
	RegisteredSubnetCounter(ctx context.Context, netuid uint16, at string) (uint64, error)
	GammaSpent(ctx context.Context, netuid uint16, service, hotkey ss58.PublicKey, at string) (uint64, error)
	GammaSpentPages(ctx context.Context, netuid uint16, service ss58.PublicKey, at, after string, fn func(chain.GammaSpentPage) error) error
}

var _ Chain = (*chain.Client)(nil)

// ErrConflict, from Store.Advance, means the stored total was no longer
// from: another worker credited first. The Scanner skips the total; the
// next scan sees the new stored value.
var ErrConflict = errors.New("credit: credited total moved")

// Store is the service's ledger.
type Store interface {
	// Credited returns the total already credited for k; 0 when none.
	Credited(ctx context.Context, k Key) (uint64, error)
	// Advance atomically moves k's credited total from `from` to `to` and
	// grants to-from units to k.Hotkey's account, creating the account on
	// its first credit (hotkey-only access: no sign-up). If the stored
	// total is not `from`, it grants nothing and returns ErrConflict. In
	// SQL: UPDATE ... SET credited = to WHERE key = k AND credited = from
	// (or INSERT for from = 0) and the balance change in one transaction.
	Advance(ctx context.Context, k Key, from, to uint64) error
}

// Scanner credits GammaSpent growth at finalized blocks.
type Scanner struct {
	Chain Chain
	Store Store
	// Services are every hotkey the service has published under on Netuid.
	Services []ss58.PublicKey
	Netuid   uint16
}

// Result reports one scan.
type Result struct {
	Head    chain.Head
	Counter uint64
	// Totals is how many totals were read.
	Totals int
	// Credits is how many were advanced, granting Units in all.
	Credits int
	Units   uint64
	// Conflicts counts totals another worker credited first, including
	// totals read at an older head than the one it credited at.
	Conflicts int
}

// Scan reads every GammaSpent total of every service hotkey at the current
// finalized block and credits each one's growth. It stops at the first
// chain or store error; what it credited before stays credited, and the
// next scan picks up the rest.
func (s *Scanner) Scan(ctx context.Context) (Result, error) {
	head, counter, err := s.at(ctx)
	res := Result{Head: head, Counter: counter}
	if err != nil {
		return res, err
	}
	for _, service := range s.Services {
		err := s.Chain.GammaSpentPages(ctx, s.Netuid, service, head.Hash, "", func(p chain.GammaSpentPage) error {
			for hotkey, total := range p.Totals {
				res.Totals++
				if err := s.advance(ctx, &res, Key{Netuid: s.Netuid, Counter: counter, Service: service, Hotkey: hotkey}, total); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return res, err
		}
	}
	return res, nil
}

// CreditHotkeys credits only the given spenders, for example the hotkeys in
// GammaSpent events, at the current finalized block. The storage total is
// still the source of truth.
func (s *Scanner) CreditHotkeys(ctx context.Context, hotkeys []ss58.PublicKey) (Result, error) {
	head, counter, err := s.at(ctx)
	res := Result{Head: head, Counter: counter}
	if err != nil {
		return res, err
	}
	for _, service := range s.Services {
		for _, hotkey := range hotkeys {
			total, err := s.Chain.GammaSpent(ctx, s.Netuid, service, hotkey, head.Hash)
			if err != nil {
				return res, err
			}
			res.Totals++
			if err := s.advance(ctx, &res, Key{Netuid: s.Netuid, Counter: counter, Service: service, Hotkey: hotkey}, total); err != nil {
				return res, err
			}
		}
	}
	return res, nil
}

func (s *Scanner) at(ctx context.Context) (chain.Head, uint64, error) {
	if s.Chain == nil || s.Store == nil {
		return chain.Head{}, 0, errors.New("credit: Scanner needs Chain and Store")
	}
	head, err := s.Chain.FinalizedHead(ctx)
	if err != nil {
		return head, 0, err
	}
	counter, err := s.Chain.RegisteredSubnetCounter(ctx, s.Netuid, head.Hash)
	return head, counter, err
}

// ErrTotalShrank means a chain total is below what was already credited
// for the same key, which the chain cannot produce within one counter. It is
// returned only after the total is read again at the current finalized head
// and is still below the credited total.
var ErrTotalShrank = errors.New("credit: chain total is below the credited total")

// recheckShrink decides what a total below the credited one means. Two
// scanners can read different finalized heads: one at a newer head credits
// first, and the other then compares its older total with that newer
// credit. So the total is read again at the current finalized head. When
// the counter has moved on (the key's subnet registration is gone) or the
// current total has caught up, the observation was stale: it is skipped and
// counted as a conflict, and nothing is granted, so crediting stays exactly
// once. Only a total still below the credited one at the current head is
// ErrTotalShrank.
func (s *Scanner) recheckShrink(ctx context.Context, res *Result, k Key, credited uint64) error {
	head, err := s.Chain.FinalizedHead(ctx)
	if err != nil {
		return err
	}
	counter, err := s.Chain.RegisteredSubnetCounter(ctx, k.Netuid, head.Hash)
	if err != nil {
		return err
	}
	if counter != k.Counter {
		res.Conflicts++
		return nil
	}
	total, err := s.Chain.GammaSpent(ctx, k.Netuid, k.Service, k.Hotkey, head.Hash)
	if err != nil {
		return err
	}
	if total >= credited {
		res.Conflicts++
		return nil
	}
	return ErrTotalShrank
}

func (s *Scanner) advance(ctx context.Context, res *Result, k Key, total uint64) error {
	credited, err := s.Store.Credited(ctx, k)
	if err != nil {
		return err
	}
	units, ok := Growth(total, credited)
	if !ok {
		return s.recheckShrink(ctx, res, k, credited)
	}
	if units == 0 {
		return nil
	}
	switch err := s.Store.Advance(ctx, k, credited, total); {
	case errors.Is(err, ErrConflict):
		res.Conflicts++
		return nil
	case err != nil:
		return err
	}
	res.Credits++
	res.Units += units
	return nil
}

// MemoryStore is an in-process Store for tests and examples. Balances are
// in units.
type MemoryStore struct {
	credited map[Key]uint64
	balance  map[ss58.PublicKey]uint64
	granted  map[ss58.PublicKey]uint64
	mu       sync.Mutex
}

// Credited implements Store.
func (m *MemoryStore) Credited(_ context.Context, k Key) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.credited[k], nil
}

// Advance implements Store.
func (m *MemoryStore) Advance(_ context.Context, k Key, from, to uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.credited == nil {
		m.credited = map[Key]uint64{}
		m.balance = map[ss58.PublicKey]uint64{}
		m.granted = map[ss58.PublicKey]uint64{}
	}
	if m.credited[k] != from || to < from {
		return ErrConflict
	}
	m.credited[k] = to
	m.balance[k.Hotkey] += to - from
	m.granted[k.Hotkey] += to - from
	return nil
}

// Balance returns what hotkey has been credited and can still spend.
func (m *MemoryStore) Balance(hotkey ss58.PublicKey) (credited, remaining uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.granted[hotkey], m.balance[hotkey]
}

// Charge takes units from hotkey's balance; false (and no change) when the
// balance cannot cover it, which a paid route answers with 402.
func (m *MemoryStore) Charge(hotkey ss58.PublicKey, units uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.balance[hotkey] < units {
		return false
	}
	m.balance[hotkey] -= units
	return true
}
