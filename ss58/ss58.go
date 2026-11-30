// Package ss58 encodes and decodes Substrate SS58 account addresses.
//
// Bittensor uses address format 42. Decode accepts any one- or two-byte
// format and reports it, so callers decide which formats they allow; the
// rest of this module compares accounts by public key, never by string.
package ss58

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/mr-tron/base58"
	"golang.org/x/crypto/blake2b"
)

// BittensorPrefix is the SS58 address format Bittensor uses.
const BittensorPrefix uint16 = 42

// PublicKey is a 32-byte Substrate account public key (AccountId32).
type PublicKey [32]byte

// ErrInvalidAddress means a string is not a well-formed SS58 address with a
// valid checksum.
var ErrInvalidAddress = errors.New("ss58: invalid address")

// String renders the key as a Bittensor (format 42) address.
func (p PublicKey) String() string {
	s, _ := Encode(p, BittensorPrefix)
	return s
}

// Hex renders the key as 0x-prefixed lowercase hex.
func (p PublicKey) Hex() string { return "0x" + hex.EncodeToString(p[:]) }

// IsZero reports whether every byte is zero.
func (p PublicKey) IsZero() bool { return p == PublicKey{} }

var preimage = []byte("SS58PRE")

// Decode returns the public key and address format of address after
// checking its blake2b-512 checksum. It accepts one-byte (0-63) and two-byte
// (64-16383) formats and only 32-byte account ids.
func Decode(address string) (PublicKey, uint16, error) {
	var pub PublicKey
	raw, err := base58.Decode(address)
	if err != nil || len(raw) < 35 {
		return pub, 0, ErrInvalidAddress
	}
	var prefix uint16
	var prefixLen int
	switch {
	case raw[0] < 64:
		prefix, prefixLen = uint16(raw[0]), 1
	case raw[0] < 128:
		lower := (raw[0]&0x3f)<<2 | raw[1]>>6
		upper := raw[1] & 0x3f
		prefix, prefixLen = uint16(lower)|uint16(upper)<<8, 2
	default:
		return pub, 0, ErrInvalidAddress
	}
	if len(raw) != prefixLen+32+2 {
		return pub, 0, ErrInvalidAddress
	}
	body := raw[:prefixLen+32]
	sum := checksum(body)
	if sum[0] != raw[len(body)] || sum[1] != raw[len(body)+1] {
		return pub, 0, ErrInvalidAddress
	}
	copy(pub[:], raw[prefixLen:prefixLen+32])
	return pub, prefix, nil
}

// MustDecode is Decode for constants; it panics on a bad address.
func MustDecode(address string) PublicKey {
	pub, _, err := Decode(address)
	if err != nil {
		panic(fmt.Sprintf("ss58: %q: %v", address, err))
	}
	return pub
}

// Encode renders pub as an SS58 address in format prefix (at most 16383).
func Encode(pub PublicKey, prefix uint16) (string, error) {
	var body []byte
	switch {
	case prefix < 64:
		body = []byte{byte(prefix)}
	case prefix < 16384:
		body = []byte{
			byte((prefix&0x00fc)>>2) | 0x40,
			byte(prefix>>8) | byte(prefix&0x0003)<<6,
		}
	default:
		return "", fmt.Errorf("ss58: address format %d out of range", prefix)
	}
	body = append(body, pub[:]...)
	sum := checksum(body)
	return base58.Encode(append(body, sum[0], sum[1])), nil
}

func checksum(body []byte) []byte {
	in := make([]byte, 0, len(preimage)+len(body))
	in = append(append(in, preimage...), body...)
	sum := blake2b.Sum512(in)
	return sum[:2]
}
