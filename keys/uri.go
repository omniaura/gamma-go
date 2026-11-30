package keys

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	schnorrkel "github.com/ChainSafe/go-schnorrkel"
	"golang.org/x/crypto/blake2b"

	"github.com/omniaura/gamma-go/ss58"
)

// DevPhrase is Substrate's public development mnemonic. "//Alice" is this
// phrase with the hard junction "Alice". Keys derived from it are public
// knowledge and must never hold value.
const DevPhrase = "bottom drive obey lake curtain smoke basket hold race lonely fit walk"

// FromURI derives a signer from a Substrate secret URI:
//
//	<phrase or 0x-hex seed>[//hard junction...][///password]
//
// An empty phrase means DevPhrase, so "//Alice" is the well-known dev key.
// Only hard junctions ("//name") are supported; a soft junction ("/name")
// is refused rather than derived differently from Substrate.
func FromURI(scheme Scheme, uri string) (Signer, error) {
	if _, err := ParseScheme(string(scheme)); err != nil {
		return nil, err
	}
	phrase, junctions, password, err := splitURI(uri)
	if err != nil {
		return nil, err
	}
	var seed [32]byte
	if strings.HasPrefix(phrase, "0x") {
		if password != "" {
			return nil, errors.New("keys: a password applies only to a mnemonic")
		}
		b, err := hex.DecodeString(phrase[2:])
		if err != nil || len(b) != 32 {
			return nil, ErrInvalidSeed
		}
		copy(seed[:], b)
	} else {
		full, err := schnorrkel.SeedFromMnemonic(phrase, password)
		if err != nil {
			return nil, fmt.Errorf("keys: invalid mnemonic: %w", err)
		}
		copy(seed[:], full[:32])
	}
	ccs := make([][32]byte, len(junctions))
	for i, j := range junctions {
		ccs[i] = chainCode(j)
	}
	switch scheme {
	case Ed25519:
		for _, cc := range ccs {
			seed = ed25519HardDerive(seed, cc)
		}
		return NewEd25519(seed[:])
	default:
		mini, err := schnorrkel.NewMiniSecretKeyFromRaw(seed)
		if err != nil {
			return nil, err
		}
		sk := mini.ExpandEd25519()
		for _, cc := range ccs {
			next, _, err := sk.HardDeriveMiniSecretKey(nil, cc)
			if err != nil {
				return nil, err
			}
			sk = next.ExpandEd25519()
		}
		return srFromSecret(sk)
	}
}

func splitURI(uri string) (phrase string, junctions []string, password string, err error) {
	rest := uri
	if i := strings.Index(rest, "///"); i >= 0 {
		rest, password = rest[:i], rest[i+3:]
	}
	if i := strings.Index(rest, "/"); i >= 0 {
		phrase, rest = rest[:i], rest[i:]
	} else {
		phrase, rest = rest, ""
	}
	phrase = strings.TrimSpace(phrase)
	if phrase == "" {
		phrase = DevPhrase
	}
	for rest != "" {
		if !strings.HasPrefix(rest, "//") {
			return "", nil, "", errors.New("keys: soft junctions are not supported; use //hard junctions")
		}
		rest = rest[2:]
		end := strings.Index(rest, "/")
		if end < 0 {
			end = len(rest)
		}
		if end == 0 {
			return "", nil, "", errors.New("keys: empty junction")
		}
		junctions = append(junctions, rest[:end])
		rest = rest[end:]
	}
	return phrase, junctions, password, nil
}

// chainCode is Substrate's DeriveJunction chain code: a decimal junction is
// its u64 little-endian, any other is its SCALE-encoded string; either is
// zero-padded to 32 bytes, or blake2b-256 hashed when longer.
func chainCode(j string) [32]byte {
	var enc []byte
	if n, err := strconv.ParseUint(j, 10, 64); err == nil {
		enc = binary.LittleEndian.AppendUint64(nil, n)
	} else {
		enc = append(compactLen(len(j)), j...)
	}
	var cc [32]byte
	if len(enc) > 32 {
		return blake2b.Sum256(enc)
	}
	copy(cc[:], enc)
	return cc
}

func compactLen(n int) []byte {
	switch {
	case n < 1<<6:
		return []byte{byte(n << 2)}
	case n < 1<<14:
		return binary.LittleEndian.AppendUint16(nil, uint16(n<<2|1))
	default:
		return binary.LittleEndian.AppendUint32(nil, uint32(n<<2|2))
	}
}

// ed25519HardDerive is blake2b-256(SCALE(("Ed25519HDKD", seed, cc))).
func ed25519HardDerive(seed, cc [32]byte) [32]byte {
	const tag = "Ed25519HDKD"
	in := append(compactLen(len(tag)), tag...)
	in = append(in, seed[:]...)
	in = append(in, cc[:]...)
	return blake2b.Sum256(in)
}

// keyfile is the unencrypted JSON hotkey file btcli writes.
type keyfile struct {
	PublicKey    string `json:"publicKey"`
	SecretPhrase string `json:"secretPhrase"`
	SecretSeed   string `json:"secretSeed"`
	SS58Address  string `json:"ss58Address"`
}

// FromKeyfile loads an unencrypted btcli hotkey file (for example
// ~/.bittensor/wallets/<wallet>/hotkeys/<hotkey>) as a signer of scheme. It
// uses secretSeed, or secretPhrase when there is no seed, and refuses the
// file when the derived key does not match its publicKey or ss58Address,
// which also catches a wrong scheme. Errors never include key material.
func FromKeyfile(scheme Scheme, path string) (Signer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKeyfile(scheme, raw)
}

// ParseKeyfile is FromKeyfile over the file's bytes.
func ParseKeyfile(scheme Scheme, raw []byte) (Signer, error) {
	var kf keyfile
	if err := json.Unmarshal(raw, &kf); err != nil {
		return nil, errors.New("keys: the keyfile is not unencrypted btcli JSON")
	}
	var s Signer
	var err error
	switch {
	case kf.SecretSeed != "":
		s, err = FromURI(scheme, kf.SecretSeed)
	case kf.SecretPhrase != "":
		s, err = FromURI(scheme, kf.SecretPhrase)
	default:
		return nil, errors.New("keys: the keyfile has no secretSeed or secretPhrase")
	}
	if err != nil {
		return nil, errors.New("keys: the keyfile secret is malformed")
	}
	pub := s.PublicKey()
	if kf.PublicKey != "" && !strings.EqualFold(strings.TrimPrefix(kf.PublicKey, "0x"), hex.EncodeToString(pub[:])) {
		return nil, fmt.Errorf("keys: the keyfile's publicKey does not match its secret under %s", scheme)
	}
	if kf.SS58Address != "" {
		want, _, err := ss58.Decode(kf.SS58Address)
		if err != nil || want != pub {
			return nil, fmt.Errorf("keys: the keyfile's ss58Address does not match its secret under %s", scheme)
		}
	}
	return s, nil
}
