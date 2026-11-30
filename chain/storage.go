package chain

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/cespare/xxhash/v2"
	"golang.org/x/crypto/blake2b"

	"github.com/omniaura/gamma-go/ss58"
)

// Twox128 is Substrate's 128-bit xxHash: XXH64 with seeds 0 and 1, each
// little-endian, concatenated. It hashes pallet and storage item names.
func Twox128(s string) []byte {
	out := make([]byte, 0, 16)
	for _, seed := range []uint64{0, 1} {
		d := xxhash.NewWithSeed(seed)
		_, _ = d.WriteString(s)
		out = binary.LittleEndian.AppendUint64(out, d.Sum64())
	}
	return out
}

// StoragePrefix is Twox128(pallet) ++ Twox128(item).
func StoragePrefix(pallet, item string) []byte {
	return append(Twox128(pallet), Twox128(item)...)
}

func subtensorPrefix(item string) []byte { return StoragePrefix("SubtensorModule", item) }

// Blake2_128Concat appends blake2b-128(pub) ++ pub to b.
func Blake2_128Concat(b []byte, pub ss58.PublicKey) []byte {
	h, _ := blake2b.New(16, nil)
	_, _ = h.Write(pub[:])
	b = h.Sum(b)
	return append(b, pub[:]...)
}

// netuidKey is a StorageMap<Identity, NetUid, _> key.
func netuidKey(item string, netuid uint16) []byte {
	return binary.LittleEndian.AppendUint16(subtensorPrefix(item), netuid)
}

// Storage keys of the items this package reads. Each is exported so a
// caller can batch them or check them against another implementation.

// GammaSpentPrefixKey is the prefix of GammaSpent(netuid, service, ·):
// StorageNMap<(Identity NetUid, Blake2_128Concat service, Blake2_128Concat hotkey), u64>.
func GammaSpentPrefixKey(netuid uint16, service ss58.PublicKey) []byte {
	return Blake2_128Concat(netuidKey("GammaSpent", netuid), service)
}

// GammaSpentKey is the key of GammaSpent(netuid, service, hotkey).
func GammaSpentKey(netuid uint16, service, hotkey ss58.PublicKey) []byte {
	return Blake2_128Concat(GammaSpentPrefixKey(netuid, service), hotkey)
}

// ServicesPrefixKey is the prefix of Services(netuid, ·):
// StorageDoubleMap<Identity NetUid, Blake2_128Concat hotkey, ServiceInfo>.
func ServicesPrefixKey(netuid uint16) []byte { return netuidKey("Services", netuid) }

// ServicesKey is the key of Services(netuid, hotkey).
func ServicesKey(netuid uint16, hotkey ss58.PublicKey) []byte {
	return Blake2_128Concat(ServicesPrefixKey(netuid), hotkey)
}

// SubnetGammaEnabledKey is the key of SubnetGammaEnabled(netuid).
func SubnetGammaEnabledKey(netuid uint16) []byte { return netuidKey("SubnetGammaEnabled", netuid) }

// RegisteredSubnetCounterKey is the key of RegisteredSubnetCounter(netuid).
func RegisteredSubnetCounterKey(netuid uint16) []byte {
	return netuidKey("RegisteredSubnetCounter", netuid)
}

// SubnetOwnerHotkeyKey is the key of SubnetOwnerHotkey(netuid).
func SubnetOwnerHotkeyKey(netuid uint16) []byte { return netuidKey("SubnetOwnerHotkey", netuid) }

// TaoUsdPriceKey is the key of the TaoUsdPrice storage value.
func TaoUsdPriceKey() []byte { return subtensorPrefix("TaoUsdPrice") }

// TaoUsdPriceOracleKey is the key of the TaoUsdPriceOracle storage value.
func TaoUsdPriceOracleKey() []byte { return subtensorPrefix("TaoUsdPriceOracle") }

func hex0x(b []byte) string { return "0x" + hex.EncodeToString(b) }

// hexBytes decodes a 0x-prefixed hex JSON string. found is false for null.
func hexBytes(raw json.RawMessage) (b []byte, found bool, err error) {
	if strings.TrimSpace(string(raw)) == "null" {
		return nil, false, nil
	}
	var s string
	if err = json.Unmarshal(raw, &s); err != nil || !strings.HasPrefix(s, "0x") {
		return nil, false, ErrMalformedReply
	}
	b, err = hex.DecodeString(s[2:])
	if err != nil {
		return nil, false, ErrMalformedReply
	}
	return b, true, nil
}

// decodeCompact reads a SCALE compact integer, returning it and the bytes
// it used.
func decodeCompact(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, ErrMalformedReply
	}
	switch b[0] & 3 {
	case 0:
		return uint64(b[0] >> 2), 1, nil
	case 1:
		if len(b) < 2 {
			return 0, 0, ErrMalformedReply
		}
		return uint64(binary.LittleEndian.Uint16(b) >> 2), 2, nil
	case 2:
		if len(b) < 4 {
			return 0, 0, ErrMalformedReply
		}
		return uint64(binary.LittleEndian.Uint32(b) >> 2), 4, nil
	default:
		n := int(b[0]>>2) + 4
		if n > 8 || len(b) < 1+n {
			return 0, 0, ErrMalformedReply
		}
		var v uint64
		for i := n - 1; i >= 0; i-- {
			v = v<<8 | uint64(b[1+i])
		}
		return v, 1 + n, nil
	}
}

func decodeU64(b []byte) (uint64, error) {
	if len(b) != 8 {
		return 0, ErrMalformedReply
	}
	return binary.LittleEndian.Uint64(b), nil
}
