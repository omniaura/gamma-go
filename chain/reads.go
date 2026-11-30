package chain

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"math/bits"
	"strings"
	"unicode/utf8"

	"github.com/omniaura/gamma-go/ss58"
)

// UnitsPerGamma is the chain's fixed point: one gamma, worth one US dollar,
// is 10^9 units. GammaSpent totals, deposits and quotes are in units.
const UnitsPerGamma = 1_000_000_000

// RaoPerTAO is one TAO in rao.
const RaoPerTAO = 1_000_000_000

// MinSpendUnits is the smallest spend_gamma amount (0.1 gamma), unless the
// spend empties the deposit.
const MinSpendUnits = 100_000_000

// KeysPageSize bounds one state_getKeysPaged page.
const KeysPageSize = 200

var (
	// ErrPagingStuck means a key page did not advance past the previous one.
	ErrPagingStuck = errors.New("chain: storage key paging did not advance")
	// ErrStopPaging, returned by a page callback, ends the scan without an
	// error.
	ErrStopPaging = errors.New("chain: stop paging")
	// ErrSubnetAbsent means the netuid has no owner hotkey: never registered
	// or dissolved. It is valid chain state, not a bad reply.
	ErrSubnetAbsent = errors.New("chain: subnet is not registered")
)

// Head is a block.
type Head struct {
	// Hash is 0x-prefixed lowercase hex.
	Hash   string
	Number uint64
}

func validBlockHash(h string) bool {
	if len(h) != 66 || !strings.HasPrefix(h, "0x") {
		return false
	}
	_, err := hex.DecodeString(h[2:])
	return err == nil
}

// FinalizedHead reads the latest GRANDPA-finalized block and its number.
func (c *Client) FinalizedHead(ctx context.Context) (Head, error) {
	raw, err := c.Call(ctx, "chain_getFinalizedHead")
	if err != nil {
		return Head{}, err
	}
	var hash string
	if err = json.Unmarshal(raw, &hash); err != nil {
		return Head{}, ErrMalformedReply
	}
	hash = strings.ToLower(hash)
	if !validBlockHash(hash) {
		return Head{}, ErrMalformedReply
	}
	n, err := c.BlockNumber(ctx, hash)
	if err != nil {
		return Head{}, err
	}
	return Head{Hash: hash, Number: n}, nil
}

// BlockNumber reads the number of the block with hash at.
func (c *Client) BlockNumber(ctx context.Context, at string) (uint64, error) {
	raw, err := c.Call(ctx, "chain_getHeader", at)
	if err != nil {
		return 0, err
	}
	var header *struct {
		Number string `json:"number"`
	}
	if err = json.Unmarshal(raw, &header); err != nil || header == nil {
		return 0, ErrMalformedReply
	}
	return parseHexUint(header.Number)
}

func parseHexUint(s string) (uint64, error) {
	if !strings.HasPrefix(s, "0x") {
		return 0, ErrMalformedReply
	}
	s = s[2:]
	if s == "" || len(s) > 16 {
		return 0, ErrMalformedReply
	}
	var n uint64
	for i := 0; i < len(s); i++ {
		d, ok := hexDigit(s[i])
		if !ok {
			return 0, ErrMalformedReply
		}
		n = n<<4 | uint64(d)
	}
	return n, nil
}

func hexDigit(c byte) (byte, bool) {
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

// Storage reads one raw storage value at a block. found is false when the
// key has no value.
func (c *Client) Storage(ctx context.Context, key []byte, at string) ([]byte, bool, error) {
	raw, err := c.Call(ctx, "state_getStorage", hex0x(key), at)
	if err != nil {
		return nil, false, err
	}
	return hexBytes(raw)
}

// GammaSpent reads GammaSpent(netuid, service, hotkey) at a block: the
// running total, in units, that hotkey has spent at service. Absent is 0.
func (c *Client) GammaSpent(ctx context.Context, netuid uint16, service, hotkey ss58.PublicKey, at string) (uint64, error) {
	b, found, err := c.Storage(ctx, GammaSpentKey(netuid, service, hotkey), at)
	if err != nil || !found {
		return 0, err
	}
	return decodeU64(b)
}

// GammaSpentPage is one page of GammaSpent totals, keyed by spender.
type GammaSpentPage struct {
	Totals map[ss58.PublicKey]uint64
	// LastKey is the page's last storage key (0x hex): pass it as after to
	// resume a later scan just past this page.
	LastKey string
}

// GammaSpentPages reads every GammaSpent(netuid, service, ·) total at a
// block, KeysPageSize at a time, and hands each page to fn, so any number
// of spenders is processed in bounded memory. after, when not empty, is a
// LastKey from an earlier scan of the same prefix. It stops at fn's first
// error and returns it, except ErrStopPaging, which ends cleanly.
func (c *Client) GammaSpentPages(ctx context.Context, netuid uint16, service ss58.PublicKey, at, after string, fn func(GammaSpentPage) error) error {
	prefix := GammaSpentPrefixKey(netuid, service)
	return c.pageKeys(ctx, prefix, at, after, func(keys []string, values map[string][]byte) error {
		page := GammaSpentPage{Totals: make(map[ss58.PublicKey]uint64, len(keys)), LastKey: keys[len(keys)-1]}
		for _, k := range keys {
			hotkey, ok := keyAccount(k, len(prefix))
			if !ok {
				return ErrMalformedReply
			}
			v, present := values[strings.ToLower(k)]
			if !present {
				// GammaSpent is a ValueQuery: a key listed at a block has a
				// value at that block. A gap is a bad reply, never a zero.
				return ErrMalformedReply
			}
			total, err := decodeU64(v)
			if err != nil {
				return err
			}
			page.Totals[hotkey] = total
		}
		return fn(page)
	})
}

// GammaSpentByHotkey reads every GammaSpent(netuid, service, ·) total at a
// block into one map. Use GammaSpentPages to stay in bounded memory.
func (c *Client) GammaSpentByHotkey(ctx context.Context, netuid uint16, service ss58.PublicKey, at string) (map[ss58.PublicKey]uint64, error) {
	out := make(map[ss58.PublicKey]uint64)
	err := c.GammaSpentPages(ctx, netuid, service, at, "", func(p GammaSpentPage) error {
		maps.Copy(out, p.Totals)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// pageKeys lists keys under prefix at a block and reads their values, one
// page at a time.
func (c *Client) pageKeys(ctx context.Context, prefix []byte, at, after string, fn func(keys []string, values map[string][]byte) error) error {
	prefixHex := hex0x(prefix)
	var start any // JSON null on the first page
	if after != "" {
		if !strings.HasPrefix(strings.ToLower(after), prefixHex) {
			return errors.New("chain: resume key is not under this prefix")
		}
		start = strings.ToLower(after)
	}
	for {
		raw, err := c.Call(ctx, "state_getKeysPaged", prefixHex, KeysPageSize, start, at)
		if err != nil {
			return err
		}
		var keys []string
		if err = json.Unmarshal(raw, &keys); err != nil {
			return ErrMalformedReply
		}
		if len(keys) == 0 {
			return nil
		}
		for i, k := range keys {
			k = strings.ToLower(k)
			if !strings.HasPrefix(k, prefixHex) {
				return ErrMalformedReply
			}
			keys[i] = k
		}
		if s, ok := start.(string); ok && keys[len(keys)-1] <= s {
			return ErrPagingStuck
		}
		values, err := c.queryStorageAt(ctx, keys, at)
		if err != nil {
			return err
		}
		if err := fn(keys, values); err != nil {
			if errors.Is(err, ErrStopPaging) {
				return nil
			}
			return err
		}
		if len(keys) < KeysPageSize {
			return nil
		}
		start = keys[len(keys)-1]
	}
}

// keyAccount takes the account out of a key ending in
// Blake2_128Concat(account), checking that the hash matches.
func keyAccount(keyHex string, prefixLen int) (ss58.PublicKey, bool) {
	var pub ss58.PublicKey
	b, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(keyHex), "0x"))
	if err != nil || len(b) != prefixLen+16+32 {
		return pub, false
	}
	copy(pub[:], b[prefixLen+16:])
	if !bytes.Equal(Blake2_128Concat(nil, pub), b[prefixLen:]) {
		return pub, false
	}
	return pub, true
}

// queryStorageAt reads several keys at one block. Absent keys are omitted.
func (c *Client) queryStorageAt(ctx context.Context, keys []string, at string) (map[string][]byte, error) {
	raw, err := c.Call(ctx, "state_queryStorageAt", keys, at)
	if err != nil {
		return nil, err
	}
	var sets []struct {
		Block   string               `json:"block"`
		Changes [][2]json.RawMessage `json:"changes"`
	}
	if err = json.Unmarshal(raw, &sets); err != nil || len(sets) != 1 {
		return nil, ErrMalformedReply
	}
	if !strings.EqualFold(sets[0].Block, at) {
		return nil, ErrMalformedReply
	}
	out := make(map[string][]byte, len(keys))
	for _, ch := range sets[0].Changes {
		var k string
		if err = json.Unmarshal(ch[0], &k); err != nil {
			return nil, ErrMalformedReply
		}
		v, found, err := hexBytes(ch[1])
		if err != nil {
			return nil, err
		}
		if found {
			out[strings.ToLower(k)] = v
		}
	}
	return out, nil
}

// SubnetGammaEnabled reads whether gamma can be minted on netuid.
func (c *Client) SubnetGammaEnabled(ctx context.Context, netuid uint16, at string) (bool, error) {
	b, found, err := c.Storage(ctx, SubnetGammaEnabledKey(netuid), at)
	if err != nil || !found {
		return false, err
	}
	if len(b) != 1 || b[0] > 1 {
		return false, ErrMalformedReply
	}
	return b[0] == 1, nil
}

// RegisteredSubnetCounter reads RegisteredSubnetCounter(netuid). It grows
// when the netuid is dissolved and registered again, which clears
// GammaSpent; a service keys its stored totals by it and starts over from
// zero when it grows. Absent is 0.
func (c *Client) RegisteredSubnetCounter(ctx context.Context, netuid uint16, at string) (uint64, error) {
	b, found, err := c.Storage(ctx, RegisteredSubnetCounterKey(netuid), at)
	if err != nil || !found {
		return 0, err
	}
	return decodeU64(b)
}

// SubnetOwnerHotkey reads SubnetOwnerHotkey(netuid); ErrSubnetAbsent when
// there is none.
func (c *Client) SubnetOwnerHotkey(ctx context.Context, netuid uint16, at string) (ss58.PublicKey, error) {
	var pub ss58.PublicKey
	b, found, err := c.Storage(ctx, SubnetOwnerHotkeyKey(netuid), at)
	if err != nil {
		return pub, err
	}
	if !found {
		return pub, ErrSubnetAbsent
	}
	if len(b) != len(pub) {
		return pub, ErrMalformedReply
	}
	copy(pub[:], b)
	return pub, nil
}

// Service is one published service: a hotkey and the URL of its services
// document, as set_service stored it.
type Service struct {
	// URL is the stored bytes as text, or 0x-hex when they are not valid
	// UTF-8 (the chain does not check them).
	URL    string
	Hotkey ss58.PublicKey
}

// DecodeServiceInfo decodes ServiceInfo { url: BoundedVec<u8> }.
func DecodeServiceInfo(b []byte) (string, error) {
	n, used, err := decodeCompact(b)
	if err != nil || uint64(len(b)-used) != n {
		return "", ErrMalformedReply
	}
	url := b[used:]
	if !utf8.Valid(url) {
		return hex0x(url), nil
	}
	return string(url), nil
}

// ServiceURL reads Services(netuid, hotkey). found is false when the hotkey
// has published nothing there, which spend_gamma refuses as a target.
func (c *Client) ServiceURL(ctx context.Context, netuid uint16, hotkey ss58.PublicKey, at string) (string, bool, error) {
	b, found, err := c.Storage(ctx, ServicesKey(netuid, hotkey), at)
	if err != nil || !found {
		return "", false, err
	}
	url, err := DecodeServiceInfo(b)
	return url, err == nil, err
}

// Services reads every service published on netuid at a block, in storage
// key order.
func (c *Client) Services(ctx context.Context, netuid uint16, at string) ([]Service, error) {
	prefix := ServicesPrefixKey(netuid)
	var out []Service
	err := c.pageKeys(ctx, prefix, at, "", func(keys []string, values map[string][]byte) error {
		for _, k := range keys {
			hotkey, ok := keyAccount(k, len(prefix))
			if !ok {
				return ErrMalformedReply
			}
			v, present := values[k]
			if !present {
				return ErrMalformedReply // listed and read at the same block
			}
			url, err := DecodeServiceInfo(v)
			if err != nil {
				return err
			}
			out = append(out, Service{Hotkey: hotkey, URL: url})
		}
		return nil
	})
	return out, err
}

// stateCall runs a runtime API at a block.
func (c *Client) stateCall(ctx context.Context, method string, args []byte, at string) ([]byte, error) {
	raw, err := c.Call(ctx, "state_call", method, hex0x(args), at)
	if err != nil {
		return nil, err
	}
	b, found, err := hexBytes(raw)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrMalformedReply
	}
	return b, nil
}

// GammaDeposit is a deposit as GammaRuntimeApi.get_gamma_deposit reports it.
type GammaDeposit struct {
	// DailySpendCap is nil when the deposit has no cap; 0 pauses it.
	DailySpendCap *uint64
	Balance       uint64
	// Spendable is the most one spend can burn now: the balance within what
	// the daily cap allows, or 0 when that is under MinSpendUnits and short
	// of the balance.
	Spendable uint64
	Coldkey   ss58.PublicKey
	Netuid    uint16
	Hotkey    ss58.PublicKey
}

// GammaDeposit runs GammaRuntimeApi.get_gamma_deposit(netuid, hotkey).
// found is false when the hotkey has no deposit on netuid.
func (c *Client) GammaDeposit(ctx context.Context, netuid uint16, hotkey ss58.PublicKey, at string) (GammaDeposit, bool, error) {
	args := binary.LittleEndian.AppendUint16(nil, netuid)
	args = append(args, hotkey[:]...)
	b, err := c.stateCall(ctx, "GammaRuntimeApi_get_gamma_deposit", args, at)
	if err != nil {
		return GammaDeposit{}, false, err
	}
	d, found, err := DecodeGammaDepositInfo(b)
	if err == nil && found && (d.Netuid != netuid || d.Hotkey != hotkey) {
		return GammaDeposit{}, false, ErrMalformedReply
	}
	return d, found, err
}

// DecodeGammaDepositInfo decodes Option<GammaDepositInfo>: netuid u16,
// hotkey, then GammaDeposit { coldkey, balance u64, daily_spend_cap
// Option<{ cap u64, bucket (u64, u64) }> }, then spendable u64.
func DecodeGammaDepositInfo(b []byte) (GammaDeposit, bool, error) {
	var d GammaDeposit
	if len(b) == 1 && b[0] == 0 {
		return d, false, nil
	}
	if len(b) < 1 || b[0] != 1 {
		return d, false, ErrMalformedReply
	}
	b = b[1:]
	if len(b) < 2+32+32+8+1 {
		return d, false, ErrMalformedReply
	}
	d.Netuid = binary.LittleEndian.Uint16(b)
	copy(d.Hotkey[:], b[2:34])
	copy(d.Coldkey[:], b[34:66])
	d.Balance = binary.LittleEndian.Uint64(b[66:74])
	rest := b[74:]
	switch rest[0] {
	case 0:
		rest = rest[1:]
	case 1:
		if len(rest) < 1+24 {
			return d, false, ErrMalformedReply
		}
		capUnits := binary.LittleEndian.Uint64(rest[1:9])
		d.DailySpendCap = &capUnits
		rest = rest[25:]
	default:
		return d, false, ErrMalformedReply
	}
	if len(rest) != 8 {
		return d, false, ErrMalformedReply
	}
	d.Spendable = binary.LittleEndian.Uint64(rest)
	return d, true, nil
}

// MintQuote is what a mint would do now.
type MintQuote struct {
	AlphaBurned uint64
	TaoValueRao uint64
	GammaUnits  uint64
}

// MintRefusedError means the quote returned the chain error that would stop
// the mint (gamma disabled on the subnet, a stale TAO/USD price, under 0.1
// gamma, too much for the pool). Detail is the SCALE DispatchError, hex, for
// diagnosis.
type MintRefusedError struct{ Detail string }

func (e *MintRefusedError) Error() string { return "chain: mint quote refused: " + e.Detail }

// QuoteMintGamma runs GammaRuntimeApi.sim_mint_gamma(netuid, amountRao):
// what spending that much TAO on alpha and burning it would mint.
func (c *Client) QuoteMintGamma(ctx context.Context, netuid uint16, amountRao uint64, at string) (MintQuote, error) {
	args := binary.LittleEndian.AppendUint16(nil, netuid)
	args = binary.LittleEndian.AppendUint64(args, amountRao)
	b, err := c.stateCall(ctx, "GammaRuntimeApi_sim_mint_gamma", args, at)
	if err != nil {
		return MintQuote{}, err
	}
	return DecodeMintQuote(b)
}

// QuoteMintGammaWithStake runs GammaRuntimeApi.sim_mint_gamma_with_stake(
// netuid, alphaAmount): what burning that much existing stake would mint.
// It reads no stake, so the caller checks the position.
func (c *Client) QuoteMintGammaWithStake(ctx context.Context, netuid uint16, alphaAmount uint64, at string) (MintQuote, error) {
	args := binary.LittleEndian.AppendUint16(nil, netuid)
	args = binary.LittleEndian.AppendUint64(args, alphaAmount)
	b, err := c.stateCall(ctx, "GammaRuntimeApi_sim_mint_gamma_with_stake", args, at)
	if err != nil {
		return MintQuote{}, err
	}
	return DecodeMintQuote(b)
}

// DecodeMintQuote decodes Result<(AlphaBalance, TaoBalance, GammaBalance),
// DispatchError>.
func DecodeMintQuote(b []byte) (MintQuote, error) {
	if len(b) == 0 {
		return MintQuote{}, ErrMalformedReply
	}
	switch b[0] {
	case 0:
		if len(b) != 1+24 {
			return MintQuote{}, ErrMalformedReply
		}
		return MintQuote{
			AlphaBurned: binary.LittleEndian.Uint64(b[1:9]),
			TaoValueRao: binary.LittleEndian.Uint64(b[9:17]),
			GammaUnits:  binary.LittleEndian.Uint64(b[17:25]),
		}, nil
	case 1:
		detail := hex.EncodeToString(b[1:])
		if len(detail) > 64 {
			detail = detail[:64]
		}
		return MintQuote{}, &MintRefusedError{Detail: detail}
	default:
		return MintQuote{}, ErrMalformedReply
	}
}

// TAO/USD price rules from the runtime (subnets/tao_usd_price.rs).
const (
	// TaoUsdPriceMaxStepPPB is how far the accepted price rises per block,
	// in parts per billion of itself, rounded up.
	TaoUsdPriceMaxStepPPB = 66_000
	// TaoUsdPriceMaxAge is the oldest feed, in blocks, a mint accepts.
	TaoUsdPriceMaxAge = 300
	// UsdPriceScale is the fixed point of the stored prices: 10^9 per USD.
	UsdPriceScale = 1_000_000_000
)

// TaoUsdPrice is the TaoUsdPriceState storage value, in 10^-9 USD per TAO.
type TaoUsdPrice struct {
	// Accepted is the accepted price at FedAt.
	Accepted uint64
	// Feed is the oracle's latest feed.
	Feed uint64
	// FedAt is the block of the latest feed.
	FedAt uint64
}

// DecodeTaoUsdPrice decodes TaoUsdPriceState { accepted, feed, fed_at }.
func DecodeTaoUsdPrice(b []byte) (TaoUsdPrice, error) {
	if len(b) != 24 {
		return TaoUsdPrice{}, ErrMalformedReply
	}
	return TaoUsdPrice{
		Accepted: binary.LittleEndian.Uint64(b[0:8]),
		Feed:     binary.LittleEndian.Uint64(b[8:16]),
		FedAt:    binary.LittleEndian.Uint64(b[16:24]),
	}, nil
}

// AcceptedAt is the price a mint at block uses, ignoring freshness: the
// accepted price raised by ceil(Accepted*66/10^6) per block since FedAt,
// never above Feed (tao_usd_price_at).
func (p TaoUsdPrice) AcceptedAt(block uint64) uint64 {
	var blocks uint64
	if block > p.FedAt {
		blocks = block - p.FedAt
	}
	step := mulDivCeil(p.Accepted, TaoUsdPriceMaxStepPPB, 1_000_000_000)
	raised := satAdd(p.Accepted, satMul(step, blocks))
	return min(raised, p.Feed)
}

// Fresh reports whether a mint at block may use this price (the feed is at
// most TaoUsdPriceMaxAge blocks old).
func (p TaoUsdPrice) Fresh(block uint64) bool {
	return block < p.FedAt || block-p.FedAt <= TaoUsdPriceMaxAge
}

func mulDivCeil(a, b, d uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	q, r := bits.Div64(hi, lo, d) // callers keep a*b/d under 2^64
	if r != 0 {
		q++
	}
	return q
}

func satAdd(a, b uint64) uint64 {
	if s := a + b; s >= a {
		return s
	}
	return ^uint64(0)
}

func satMul(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 {
		return ^uint64(0)
	}
	return lo
}

// TaoUsdPrice reads the TAO/USD price state. found is false before the
// first feed.
func (c *Client) TaoUsdPrice(ctx context.Context, at string) (TaoUsdPrice, bool, error) {
	b, found, err := c.Storage(ctx, TaoUsdPriceKey(), at)
	if err != nil || !found {
		return TaoUsdPrice{}, false, err
	}
	p, err := DecodeTaoUsdPrice(b)
	return p, err == nil, err
}
