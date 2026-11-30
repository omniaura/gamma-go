// Package credit turns chain GammaSpent totals into exactly-once credits.
//
// GammaSpent(netuid, service, hotkey) only grows, until the subnet is
// dissolved, which clears it and bumps RegisteredSubnetCounter(netuid). A
// service stores, per (netuid, counter, service, hotkey), the total it has
// already credited, and at each finalized block credits the growth. Keying
// by the counter makes a re-registered subnet start from zero by itself.
//
// The math converts in integers with no float rounding: amounts are in
// chain units (10^9 per gamma, 1 gamma = 1 USD), and a balance kept in some
// other token is credited cumulatively, so fractional tokens carry forward
// instead of being lost on every small spend.
package credit

import (
	"fmt"
	"math"
	"math/big"

	"github.com/omniaura/gamma-go/chain"
	"github.com/omniaura/gamma-go/ss58"
)

// Key names one running total.
type Key struct {
	Netuid uint16
	// Counter is RegisteredSubnetCounter(Netuid) at the block read.
	Counter uint64
	Service ss58.PublicKey
	Hotkey  ss58.PublicKey
}

// PaymentID names the credit that brings Key's credited total to
// creditedTotal. It is a natural idempotency key for a ledger row: a replay
// of the same credit produces the same id.
func (k Key) PaymentID(creditedTotal uint64) string {
	return fmt.Sprintf("gamma:%d:%d:%x:%x:%d", k.Netuid, k.Counter, k.Service[:], k.Hotkey[:], creditedTotal)
}

// Growth is the uncredited part of a total: total - credited, or 0 when the
// total has not grown. A total below what was credited for the same Key
// cannot happen on chain (it only grows within one counter) and reports
// ok false so the caller can stop and investigate rather than debit.
func Growth(total, credited uint64) (units uint64, ok bool) {
	if total < credited {
		return 0, false
	}
	return total - credited, true
}

// TokensFor converts units to a balance kept in tokens at tokensPerUSD,
// rounding down. ok is false when the result is not positive or does not
// fit an int64.
func TokensFor(units uint64, tokensPerUSD int64) (int64, bool) {
	if units == 0 || tokensPerUSD <= 0 {
		return 0, false
	}
	t := new(big.Int).Mul(new(big.Int).SetUint64(units), big.NewInt(tokensPerUSD))
	t.Quo(t, big.NewInt(chain.UnitsPerGamma))
	if !t.IsInt64() || t.Sign() <= 0 {
		return 0, false
	}
	return t.Int64(), true
}

// CumulativeTokens is floor(total*rate/10^9) - floor(credited*rate/10^9):
// the tokens owed for growing a credited total from credited to total, with
// each fractional token carried into the next credit. ok is false when
// nothing is owed yet (a sub-token growth, or no growth) or the result does
// not fit an int64; in the first case store nothing and keep credited as
// it is, so the remainder is credited later.
func CumulativeTokens(total, credited uint64, tokensPerUSD int64) (int64, bool) {
	if tokensPerUSD <= 0 || total <= credited {
		return 0, false
	}
	rate := big.NewInt(tokensPerUSD)
	per := big.NewInt(chain.UnitsPerGamma)
	hi := new(big.Int).Quo(new(big.Int).Mul(new(big.Int).SetUint64(total), rate), per)
	lo := new(big.Int).Quo(new(big.Int).Mul(new(big.Int).SetUint64(credited), rate), per)
	d := hi.Sub(hi, lo)
	if d.Sign() <= 0 || !d.IsInt64() {
		return 0, false
	}
	return d.Int64(), true
}

// UnitsForTokens converts a token balance back to units, rounding down so
// a balance is never overstated. A non-positive balance or rate is 0.
func UnitsForTokens(tokens, tokensPerUSD int64) uint64 {
	if tokens <= 0 || tokensPerUSD <= 0 {
		return 0
	}
	u := new(big.Int).Mul(big.NewInt(tokens), big.NewInt(chain.UnitsPerGamma))
	u.Quo(u, big.NewInt(tokensPerUSD))
	if !u.IsUint64() {
		return math.MaxUint64
	}
	return u.Uint64()
}
