package btauth

import (
	"context"
	"sync"
	"time"

	"github.com/omniaura/gamma-go/ss58"
)

// NonceStore remembers accepted (hotkey, nonce) pairs.
//
// Record must atomically insert the pair and report whether it was new;
// false means it was already accepted. expiresAt is when the pair can no
// longer pass the freshness check, after which it may be forgotten. A
// service with several processes needs a shared store: an INSERT ... ON
// CONFLICT DO NOTHING on a (hotkey, nonce) primary key, or Redis
// SET key 1 NX PXAT <expiresAt>, is exactly this shape.
type NonceStore interface {
	Record(ctx context.Context, hotkey ss58.PublicKey, nonce int64, expiresAt time.Time) (bool, error)
}

type nonceKey struct {
	hotkey ss58.PublicKey
	nonce  int64
}

// MemoryNonceStore is an in-process NonceStore for a single-process server
// or tests. The zero value is ready to use.
type MemoryNonceStore struct {
	// Now defaults to time.Now; it decides when pairs expire.
	Now       func() time.Time
	seen      map[nonceKey]time.Time
	nextSweep time.Time
	mu        sync.Mutex
}

// sweepInterval bounds how often Record scans for expired pairs.
const sweepInterval = time.Second

// Record implements NonceStore.
func (m *MemoryNonceStore) Record(_ context.Context, hotkey ss58.PublicKey, nonce int64, expiresAt time.Time) (bool, error) {
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	t := now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		m.seen = make(map[nonceKey]time.Time)
	}
	if !t.Before(m.nextSweep) {
		for k, exp := range m.seen {
			if !t.Before(exp) {
				delete(m.seen, k)
			}
		}
		m.nextSweep = t.Add(sweepInterval)
	}
	k := nonceKey{hotkey: hotkey, nonce: nonce}
	if exp, ok := m.seen[k]; ok && t.Before(exp) {
		return false, nil
	}
	m.seen[k] = expiresAt
	return true, nil
}

// Len reports how many pairs are held, including expired ones not yet
// swept.
func (m *MemoryNonceStore) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.seen)
}
