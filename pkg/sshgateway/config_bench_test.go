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
		plan := Build(routes)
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
		plan := Build(routes)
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
		plan := Build(routes)
		if len(plan.Problems) != 0 {
			b.Fatalf("unexpected problems: %v", plan.Problems)
		}
	}
}

func BenchmarkBuildAndMarshalSharded_10000Routes(b *testing.B) {
	routes := benchRoutes(b, 10000, false)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		plan := Build(routes)
		if _, err := MarshalSharded(plan, DefaultMaxShardBytes); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMarshalAndParseSharded_10000Routes(b *testing.B) {
	routes := benchRoutes(b, 10000, false)
	plan := Build(routes)
	shards, err := MarshalSharded(plan, DefaultMaxShardBytes)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		for _, s := range shards {
			if _, parseErr := ParseShard(s.Data, s.Index); parseErr != nil {
				b.Fatal(parseErr)
			}
		}
	}
}
