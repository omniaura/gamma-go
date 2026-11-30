package keys

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/omniaura/gamma-go/ss58"
)

// Public Substrate development keys. Nothing here is or can hold value.
const (
	aliceSr = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
	bobSr   = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
	aliceEd = "5FA9nQDVg267DEd8m1ZypXLBnvN7SFxYwV7ndqSYGiN9TTpu"
	// Substrate's well-known dev seed (the mini secret of DevPhrase).
	devSeed = "0xfac7959dbfe72f052e5a0c3c8d6530f202b02fd8f9f5ca3580ec8deb7797479e"
)

func TestDevURIsDeriveTheWellKnownAccounts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		uri    string
		scheme Scheme
		want   string
	}{
		{"//Alice", Sr25519, aliceSr},
		{"//Bob", Sr25519, bobSr},
		{"//Alice", Ed25519, aliceEd},
		{DevPhrase + "//Alice", Sr25519, aliceSr},
		{devSeed + "//Alice", Sr25519, aliceSr},
		{devSeed + "//Alice", Ed25519, aliceEd},
	} {
		s, err := FromURI(tc.scheme, tc.uri)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.scheme, tc.uri, err)
		}
		if s.Address() != tc.want || s.Scheme() != tc.scheme {
			t.Errorf("%s %s = %s, want %s", tc.scheme, tc.uri, s.Address(), tc.want)
		}
		if s.PublicKey() != ss58.MustDecode(tc.want) {
			t.Errorf("%s %s public key mismatch", tc.scheme, tc.uri)
		}
	}
}

func TestDevSeedIsTheMnemonicSeed(t *testing.T) {
	t.Parallel()
	a, err := FromURI(Sr25519, DevPhrase)
	if err != nil {
		t.Fatal(err)
	}
	b, err := FromURI(Sr25519, devSeed)
	if err != nil {
		t.Fatal(err)
	}
	if a.Address() != b.Address() {
		t.Fatalf("phrase %s != seed %s", a.Address(), b.Address())
	}
	// A password changes the key.
	c, err := FromURI(Sr25519, "//Alice///secret")
	if err != nil || c.Address() == aliceSr {
		t.Fatalf("password ignored: %v", err)
	}
}

func TestURIRefusals(t *testing.T) {
	t.Parallel()
	for _, uri := range []string{"//Alice/soft", "/soft", "//", "0x1234", devSeed + "///pw", "not a valid mnemonic phrase at all"} {
		if _, err := FromURI(Sr25519, uri); err == nil {
			t.Errorf("FromURI(%q) accepted", uri)
		}
	}
	if _, err := FromURI("hashed", "//Alice"); err == nil {
		t.Error("an unsupported scheme was accepted")
	}
}

func TestChainCodes(t *testing.T) {
	t.Parallel()
	alice := chainCode("Alice")
	if hex.EncodeToString(alice[:6]) != "14416c696365" || alice[6] != 0 {
		t.Fatalf("Alice chain code = %x", alice)
	}
	n := chainCode("1")
	if n[0] != 1 || n[1] != 0 {
		t.Fatalf("numeric chain code = %x", n)
	}
	long := chainCode(strings.Repeat("x", 40))
	if long == ([32]byte{}) || long[0] == 0xa0 {
		t.Fatalf("a junction over 32 bytes must be hashed: %x", long)
	}
}

func TestSignVerifyExactSchemeOnly(t *testing.T) {
	t.Parallel()
	msg := []byte("btauth/1 test message")
	for _, scheme := range []Scheme{Sr25519, Ed25519} {
		s, err := FromURI(scheme, "//Alice")
		if err != nil {
			t.Fatal(err)
		}
		sig, err := s.Sign(msg)
		if err != nil || len(sig) != SignatureSize {
			t.Fatalf("%s sign: %d bytes, %v", scheme, len(sig), err)
		}
		if !Verify(scheme, s.PublicKey(), msg, sig) {
			t.Fatalf("%s: own signature does not verify", scheme)
		}
		other := Ed25519
		if scheme == Ed25519 {
			other = Sr25519
		}
		if Verify(other, s.PublicKey(), msg, sig) {
			t.Fatalf("%s signature verified under %s", scheme, other)
		}
		if Verify(scheme, s.PublicKey(), append(msg, '!'), sig) {
			t.Fatalf("%s: signature verified over another message", scheme)
		}
		wrapped := append(append([]byte("<Bytes>"), msg...), "</Bytes>"...)
		if Verify(scheme, s.PublicKey(), wrapped, sig) {
			t.Fatalf("%s: verified the <Bytes> form", scheme)
		}
		if Verify(scheme, s.PublicKey(), msg, sig[:63]) || Verify("hashed", s.PublicKey(), msg, sig) {
			t.Fatalf("%s: short signature or unknown scheme verified", scheme)
		}
	}
}

func TestKeyfile(t *testing.T) {
	t.Parallel()
	alice, _ := FromURI(Sr25519, devSeed+"//Alice")
	pub := alice.PublicKey()
	dev := mustURI(t, Sr25519, DevPhrase)
	devPub := dev.PublicKey()
	good := `{"secretPhrase":"` + DevPhrase + `","publicKey":"0x` + hex.EncodeToString(devPub[:]) + `"}`
	s, err := ParseKeyfile(Sr25519, []byte(good))
	if err != nil || s.Address() != dev.Address() {
		t.Fatalf("keyfile: %v", err)
	}
	// The same file read as ed25519 does not match its publicKey.
	if _, err := ParseKeyfile(Ed25519, []byte(good)); err == nil {
		t.Fatal("a wrong scheme was accepted")
	}
	bad := `{"secretSeed":"` + devSeed + `","ss58Address":"` + pub.String() + `"}`
	if _, err := ParseKeyfile(Sr25519, []byte(bad)); err == nil {
		t.Fatal("a mismatched ss58Address was accepted")
	}
	if _, err := ParseKeyfile(Sr25519, []byte(`{"secretSeed":"0xzz"}`)); err == nil || strings.Contains(err.Error(), "zz") {
		t.Fatalf("malformed seed: %v", err)
	}
	if _, err := ParseKeyfile(Sr25519, []byte(`not json`)); err == nil {
		t.Fatal("non-JSON accepted")
	}
}

func mustURI(t *testing.T, scheme Scheme, uri string) Signer {
	t.Helper()
	s, err := FromURI(scheme, uri)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
