// Package keys verifies and makes Substrate sr25519 and ed25519 signatures
// over raw messages, the two hotkey schemes btauth/1 accepts.
//
// sr25519 uses the "substrate" signing context, as chain extrinsics do;
// ed25519 is plain RFC 8032. Messages are signed and verified exactly as
// given: this package never adds or accepts the Polkadot "<Bytes>" wrapper.
// A caller always names the scheme it trusts for a key; Verify never tries
// another one.
package keys

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	schnorrkel "github.com/ChainSafe/go-schnorrkel"

	"github.com/omniaura/gamma-go/ss58"
)

// Scheme is a Substrate account signature scheme.
type Scheme string

const (
	Sr25519 Scheme = "sr25519"
	Ed25519 Scheme = "ed25519"
)

// SignatureSize is the size of an sr25519 or ed25519 signature.
const SignatureSize = 64

// ParseScheme accepts "sr25519" and "ed25519" and nothing else.
func ParseScheme(s string) (Scheme, error) {
	switch Scheme(s) {
	case Sr25519, Ed25519:
		return Scheme(s), nil
	}
	return "", fmt.Errorf("keys: unsupported scheme %q", s)
}

// substrateContext is the sr25519 signing context Substrate uses.
var substrateContext = []byte("substrate")

// Verify reports whether sig is a valid signature by pub over exactly
// message under exactly scheme. Malformed keys or signatures, and unknown
// schemes, return false.
func Verify(scheme Scheme, pub ss58.PublicKey, message, sig []byte) bool {
	if len(sig) != SignatureSize {
		return false
	}
	switch scheme {
	case Sr25519:
		pk, err := schnorrkel.NewPublicKey(pub)
		if err != nil {
			return false
		}
		var raw [SignatureSize]byte
		copy(raw[:], sig)
		s := new(schnorrkel.Signature)
		if err := s.Decode(raw); err != nil {
			return false
		}
		ok, err := pk.Verify(s, schnorrkel.NewSigningContext(substrateContext, message))
		return err == nil && ok
	case Ed25519:
		return ed25519.Verify(pub[:], message, sig)
	default:
		return false
	}
}

// Signer is a hotkey that signs raw messages.
type Signer interface {
	Scheme() Scheme
	PublicKey() ss58.PublicKey
	// Address is the SS58 address the signer presents (format 42 unless
	// the signer was built with another).
	Address() string
	// Sign returns the 64-byte signature over exactly message.
	Sign(message []byte) ([]byte, error)
}

// ErrInvalidSeed means a seed is not 32 bytes.
var ErrInvalidSeed = errors.New("keys: a seed must be 32 bytes")

type edSigner struct {
	priv    ed25519.PrivateKey
	pub     ss58.PublicKey
	address string
}

// NewEd25519 returns an ed25519 signer for a 32-byte seed (the Substrate
// "secret seed" of an ed25519 key).
func NewEd25519(seed []byte) (Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, ErrInvalidSeed
	}
	priv := ed25519.NewKeyFromSeed(seed)
	var pub ss58.PublicKey
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return &edSigner{priv: priv, pub: pub, address: pub.String()}, nil
}

func (s *edSigner) Scheme() Scheme            { return Ed25519 }
func (s *edSigner) PublicKey() ss58.PublicKey { return s.pub }
func (s *edSigner) Address() string           { return s.address }
func (s *edSigner) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, message), nil
}

type srSigner struct {
	sk      *schnorrkel.SecretKey
	pub     ss58.PublicKey
	address string
}

// NewSr25519 returns an sr25519 signer for a 32-byte mini secret key (the
// Substrate "secret seed" of an sr25519 key), expanded the way Substrate
// expands it (ExpandEd25519).
func NewSr25519(seed []byte) (Signer, error) {
	if len(seed) != schnorrkel.MiniSecretKeySize {
		return nil, ErrInvalidSeed
	}
	var raw [schnorrkel.MiniSecretKeySize]byte
	copy(raw[:], seed)
	mini, err := schnorrkel.NewMiniSecretKeyFromRaw(raw)
	if err != nil {
		return nil, err
	}
	return srFromSecret(mini.ExpandEd25519())
}

func srFromSecret(sk *schnorrkel.SecretKey) (Signer, error) {
	pk, err := sk.Public()
	if err != nil {
		return nil, err
	}
	pub := ss58.PublicKey(pk.Encode())
	return &srSigner{sk: sk, pub: pub, address: pub.String()}, nil
}

func (s *srSigner) Scheme() Scheme            { return Sr25519 }
func (s *srSigner) PublicKey() ss58.PublicKey { return s.pub }
func (s *srSigner) Address() string           { return s.address }
func (s *srSigner) Sign(message []byte) ([]byte, error) {
	sig, err := s.sk.Sign(schnorrkel.NewSigningContext(substrateContext, message))
	if err != nil {
		return nil, err
	}
	enc := sig.Encode()
	return enc[:], nil
}

// New returns a signer of scheme for a 32-byte seed.
func New(scheme Scheme, seed []byte) (Signer, error) {
	switch scheme {
	case Sr25519:
		return NewSr25519(seed)
	case Ed25519:
		return NewEd25519(seed)
	}
	return nil, fmt.Errorf("keys: unsupported scheme %q", scheme)
}
