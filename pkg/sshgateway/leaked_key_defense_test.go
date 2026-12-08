package sshgateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func syntheticSKEd25519KeyLine(t *testing.T) (string, []byte) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	wire := ssh.Marshal(struct {
		Name        string
		KeyBytes    []byte
		Application string
	}{
		Name:        ssh.KeyAlgoSKED25519,
		KeyBytes:    []byte(pub),
		Application: "ssh:",
	})
	return ssh.KeyAlgoSKED25519 + " " + base64.StdEncoding.EncodeToString(wire), wire
}

func TestIsHardwareKeyType(t *testing.T) {
	cases := []struct {
		keyType string
		want    bool
	}{
		{ssh.KeyAlgoSKED25519, true},
		{ssh.KeyAlgoSKECDSA256, true},
		{ssh.KeyAlgoED25519, false},
		{ssh.KeyAlgoRSA, false},
		{ssh.KeyAlgoECDSA256, false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsHardwareKeyType(tc.keyType); got != tc.want {
			t.Errorf("IsHardwareKeyType(%q) = %v, want %v", tc.keyType, got, tc.want)
		}
	}
}

func TestRequireHardwareKeyValidationAndBinaryShard(t *testing.T) {
	_, softKeyLine, err := GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	hwKeyLine, hwWire := syntheticSKEd25519KeyLine(t)
	hk := hostKey(t)

	softSet, err := ParseAuthorizedKeySet(softKeyLine+"\n", 8)
	if err != nil {
		t.Fatalf("ParseAuthorizedKeySet(soft): %v", err)
	}
	hwSet, err := ParseAuthorizedKeySet(hwKeyLine+"\n", 8)
	if err != nil {
		t.Fatalf("ParseAuthorizedKeySet(hw): %v", err)
	}
	mixedSet, err := ParseAuthorizedKeySet(hwKeyLine+"\n"+softKeyLine+"\n", 8)
	if err != nil {
		t.Fatalf("ParseAuthorizedKeySet(mixed): %v", err)
	}

	t.Run("rule-level requireHardwareKey rejects software key inline and via keyset", func(t *testing.T) {
		rInline := Route{
			Namespace: testNSProd, Name: "soft-inline", Created: time.Unix(1, 0),
			Rules: []Rule{{
				Usernames:          []string{"alice"},
				AuthorizedKeys:     []string{softKeyLine},
				Backend:            testBackend,
				BackendUser:        testBackendUser,
				HostKey:            hk,
				RequireHardwareKey: true,
			}},
		}
		if p, bad := ValidateRoute(rInline); !bad || p.Reason != ReasonInvalidAuthorizedKeys {
			t.Fatalf("ValidateRoute(soft inline) = (%+v, %v), want InvalidAuthorizedKeys", p, bad)
		}

		rSet := Route{
			Namespace: testNSProd, Name: "soft-set", Created: time.Unix(2, 0),
			Rules: []Rule{{
				Usernames:          []string{testUserBob},
				AuthorizedKeySets:  []AuthorizedKeySet{softSet},
				Backend:            testBackend,
				BackendUser:        testBackendUser,
				HostKey:            hk,
				RequireHardwareKey: true,
			}},
		}
		if p, bad := ValidateRoute(rSet); !bad || p.Reason != ReasonInvalidAuthorizedKeys {
			t.Fatalf("ValidateRoute(soft keyset) = (%+v, %v), want InvalidAuthorizedKeys", p, bad)
		}

		rMixed := Route{
			Namespace: testNSProd, Name: "mixed-set", Created: time.Unix(3, 0),
			Rules: []Rule{{
				Usernames:          []string{"carol"},
				AuthorizedKeySets:  []AuthorizedKeySet{mixedSet},
				Backend:            testBackend,
				BackendUser:        testBackendUser,
				HostKey:            hk,
				RequireHardwareKey: true,
			}},
		}
		if p, bad := ValidateRoute(rMixed); !bad || p.Reason != ReasonInvalidAuthorizedKeys {
			t.Fatalf("ValidateRoute(mixed keyset) = (%+v, %v), want InvalidAuthorizedKeys", p, bad)
		}
	})

	t.Run("gateway-level requireHardwareKey matches between BuildWithOptions and Builder", func(t *testing.T) {
		rSoft := Route{
			Namespace: testNSProd, Name: "r-soft", Created: time.Unix(1, 0),
			Rules: []Rule{{
				Usernames:      []string{"alice"},
				AuthorizedKeys: []string{softKeyLine},
				Backend:        testBackend,
				BackendUser:    testBackendUser,
				HostKey:        hk,
			}},
		}
		rHW := Route{
			Namespace: testNSProd, Name: "r-hw", Created: time.Unix(2, 0),
			Rules: []Rule{{
				Usernames:         []string{testUserBob},
				AuthorizedKeySets: []AuthorizedKeySet{hwSet},
				Backend:           testBackend,
				BackendUser:       testBackendUser,
				HostKey:           hk,
			}},
		}

		want := BuildWithOptions([]Route{rSoft, rHW}, BuildOptions{RequireHardwareKey: true})
		if len(want.Routes) != 1 || want.Routes[0].Usernames[0] != testUserBob || !want.Routes[0].RequireHardwareKey {
			t.Fatalf("BuildWithOptions routes = %+v, want only bob with RequireHardwareKey=true", want.Routes)
		}
		if prob := want.Problems["prod/r-soft"]; prob.Reason != ReasonInvalidAuthorizedKeys {
			t.Fatalf("BuildWithOptions problem for r-soft = %+v, want InvalidAuthorizedKeys", prob)
		}

		b := NewBuilder(BuilderOptions{RequireHardwareKey: true})
		b.Begin()
		b.Set(rSoft, 1)
		b.Set(rHW, 1)
		got := b.Commit()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Builder plan differs from BuildWithOptions:\n got: %+v\nwant: %+v", got, want)
		}

		// Binary shard round-trip preserves RequireHardwareKey flag.
		raw, err := MarshalBinaryShard(0, 1, 1, ShardOptions{}, want.Routes)
		if err != nil {
			t.Fatalf("MarshalBinaryShard: %v", err)
		}
		bs, err := OpenBinaryShard(raw)
		if err != nil {
			t.Fatalf("OpenBinaryShard: %v", err)
		}
		ref, ok := bs.LookupUser(testUserBob)
		if !ok {
			t.Fatalf("LookupUser(bob) not found")
		}
		if !bs.RequireHardwareKey(ref) {
			t.Fatalf("BinaryShard.RequireHardwareKey(bob) = false, want true")
		}
		if !bs.AuthorizeKey(ref, hwWire) {
			t.Fatalf("BinaryShard.AuthorizeKey(bob, hwWire) = false, want true")
		}
	})
}
