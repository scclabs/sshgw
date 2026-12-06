package sshgateway

import (
	"fmt"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func benchRoutes(b *testing.B, count int) []Route {
	b.Helper()
	_, clientPub, err := GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}
	_, hostPubLine, err := GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}
	hostPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hostPubLine))
	if err != nil {
		b.Fatal(err)
	}

	routes := make([]Route, count)
	baseTime := time.Unix(1700000000, 0)
	for i := range count {
		routes[i] = Route{
			Namespace: fmt.Sprintf("project-%d", i%50),
			Name:      fmt.Sprintf("route-%d", i),
			Created:   baseTime.Add(time.Duration(i) * time.Second),
			Rules: []Rule{{
				Usernames:      []string{fmt.Sprintf("user_%d", i)},
				AuthorizedKeys: []string{clientPub + " dev@laptop"},
				AllowedCIDRs:   []string{testAllowCIDR, testAllowCIDR2},
				DeniedCIDRs:    []string{"10.1.0.0/16"},
				Backend:        fmt.Sprintf("sshd-%d.project-%d.svc:22", i, i%50),
				BackendUser:    "agent",
				HostKey:        hostPub,
			}},
		}
	}
	return routes
}

func BenchmarkBuild_100Routes(b *testing.B) {
	routes := benchRoutes(b, 100)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		plan := Build("/etc/sshgateway/identity/ssh-privatekey", routes)
		if len(plan.Problems) != 0 {
			b.Fatalf("unexpected problems: %v", plan.Problems)
		}
	}
}

func BenchmarkBuild_10000Routes(b *testing.B) {
	routes := benchRoutes(b, 10000)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		plan := Build("/etc/sshgateway/identity/ssh-privatekey", routes)
		if len(plan.Problems) != 0 {
			b.Fatalf("unexpected problems: %v", plan.Problems)
		}
	}
}

func BenchmarkBuildAndMarshal_100Routes(b *testing.B) {
	routes := benchRoutes(b, 100)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		plan := Build("/etc/sshgateway/identity/ssh-privatekey", routes)
		if _, err := plan.Config.Marshal(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildAndMarshal_10000Routes(b *testing.B) {
	routes := benchRoutes(b, 10000)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		plan := Build("/etc/sshgateway/identity/ssh-privatekey", routes)
		if _, err := plan.Config.Marshal(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNormalizeAuthorizedKey(b *testing.B) {
	_, pub, err := GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}
	line := pub + " user@host"
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := NormalizeAuthorizedKey(line); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFormatAuthorizedKeysFromOption(b *testing.B) {
	allowed := []string{"10.0.0.5/8", testAllowCIDR2}
	denied := []string{"10.1.0.9/16"}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := FormatAuthorizedKeysFromOption(allowed, denied); err != nil {
			b.Fatal(err)
		}
	}
}
