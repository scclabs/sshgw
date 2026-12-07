package sshgateway

import (
	"fmt"
	"testing"
	"time"
)

func benchRoutes(b *testing.B, count int, uniqueKeys bool) []Route {
	b.Helper()
	_, clientPub, err := GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}
	_, hostPubLine, err := GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}
	hostPub, err := ParsePublicKey(hostPubLine)
	if err != nil {
		b.Fatal(err)
	}

	routes := make([]Route, count)
	baseTime := time.Unix(1700000000, 0)
	for i := range count {
		authKey := clientPub + " dev@laptop"
		if uniqueKeys {
			authKey = fmt.Sprintf("%s user-%d@laptop", clientPub, i)
		}
		routes[i] = Route{
			Namespace: fmt.Sprintf("ns-%d", i%50),
			Name:      fmt.Sprintf("route-%d", i),
			Created:   baseTime.Add(time.Duration(i) * time.Second),
			Rules: []Rule{{
				Usernames:      []string{fmt.Sprintf("user_%d", i)},
				AuthorizedKeys: []string{authKey},
				AllowedCIDRs:   []string{testAllowCIDR, testAllowCIDR2},
				DeniedCIDRs:    []string{testDenyCIDR16},
				Backend:        fmt.Sprintf("sshd-%d.ns-%d.svc:22", i, i%50),
				BackendUser:    "app",
				HostKey:        hostPub,
			}},
		}
	}
	return routes
}

func BenchmarkBuild_100Routes(b *testing.B) {
	routes := benchRoutes(b, 100, false)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		plan := Build(testPrivateKey, routes)
		if len(plan.Problems) != 0 {
			b.Fatalf("unexpected problems: %v", plan.Problems)
		}
	}
}

func BenchmarkBuild_10000Routes(b *testing.B) {
	routes := benchRoutes(b, 10000, false)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		plan := Build(testPrivateKey, routes)
		if len(plan.Problems) != 0 {
			b.Fatalf("unexpected problems: %v", plan.Problems)
		}
	}
}

func BenchmarkBuild_20000UniqueKeys(b *testing.B) {
	routes := benchRoutes(b, 20000, true)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		plan := Build(testPrivateKey, routes)
		if len(plan.Problems) != 0 {
			b.Fatalf("unexpected problems: %v", plan.Problems)
		}
	}
}

func BenchmarkBuildAndMarshal_100Routes(b *testing.B) {
	routes := benchRoutes(b, 100, false)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		plan := Build(testPrivateKey, routes)
		if _, err := plan.Config.Marshal(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildAndMarshal_10000Routes(b *testing.B) {
	routes := benchRoutes(b, 10000, false)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		plan := Build(testPrivateKey, routes)
		if _, err := plan.Config.Marshal(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildAndMarshalSharded_10000Routes(b *testing.B) {
	routes := benchRoutes(b, 10000, false)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		plan := Build(testPrivateKey, routes)
		if _, err := plan.Config.MarshalSharded(DefaultMaxShardBytes); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkValidateRoute(b *testing.B) {
	routes := benchRoutes(b, 1, false)
	r := routes[0]
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if p, bad := ValidateRoute(r); bad {
			b.Fatalf("unexpected problem: %+v", p)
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

func BenchmarkParseCIDRList(b *testing.B) {
	raw := []string{"10.0.0.5/8", testAllowCIDR2, "10.1.0.9/16"}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := ParseCIDRList(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildAndMarshalLuaSharded_10000Routes(b *testing.B) {
	routes := benchRoutes(b, 10000, false)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		plan := Build(testPrivateKey, routes)
		if _, err := MarshalLuaSharded(plan, DefaultMaxShardBytes); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMarshalLuaSharded_10000Routes(b *testing.B) {
	routes := benchRoutes(b, 10000, false)
	plan := Build(testPrivateKey, routes)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := MarshalLuaSharded(plan, DefaultMaxShardBytes); err != nil {
			b.Fatal(err)
		}
	}
}
