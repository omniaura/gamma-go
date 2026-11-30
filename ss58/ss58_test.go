package ss58

import (
	"strings"
	"testing"
)

const alice = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"

func TestRoundTripAndFormats(t *testing.T) {
	t.Parallel()
	pub, prefix, err := Decode(alice)
	if err != nil || prefix != BittensorPrefix {
		t.Fatalf("decode: %d %v", prefix, err)
	}
	if pub.Hex() != "0xd43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d" {
		t.Fatalf("alice = %s", pub.Hex())
	}
	if pub.String() != alice {
		t.Fatalf("encode = %s", pub)
	}
	for _, p := range []uint16{0, 2, 63, 64, 255, 1284, 16383} {
		s, err := Encode(pub, p)
		if err != nil {
			t.Fatal(err)
		}
		back, gotPrefix, err := Decode(s)
		if err != nil || back != pub || gotPrefix != p {
			t.Errorf("format %d: %s -> %d %v", p, s, gotPrefix, err)
		}
	}
	if _, err := Encode(pub, 16384); err == nil {
		t.Fatal("format 16384 accepted")
	}
}

func TestDecodeRefuses(t *testing.T) {
	t.Parallel()
	last := alice[len(alice)-1]
	swap := byte('Z')
	if last == 'Z' {
		swap = 'Y'
	}
	for _, bad := range []string{"", "5notanaddress", alice[:len(alice)-1] + string(swap), strings.Repeat("1", 48), alice + "1", "0OIl"} {
		if _, _, err := Decode(bad); err == nil {
			t.Errorf("Decode(%q) accepted", bad)
		}
	}
	if !(PublicKey{}).IsZero() {
		t.Fatal("IsZero")
	}
}
