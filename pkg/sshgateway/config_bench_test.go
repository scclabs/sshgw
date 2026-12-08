package sshgateway

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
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

func BenchmarkCompileSharded_10000Routes(b *testing.B) {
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
			if _, parseErr := CompileShard(s.Data, s.Index); parseErr != nil {
				b.Fatal(parseErr)
			}
		}
	}
}

func BenchmarkEstimateRouteEntriesBytes_10000Routes(b *testing.B) {
	routes := benchRoutes(b, 10000, false)
	plan := Build(routes)
	opts := ShardOptions{
		GatewayAllowedCIDRs: []string{testAllowCIDR},
		GatewayDeniedCIDRs:  []string{testDenyCIDR16},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if n := EstimateRouteEntriesBytes(plan.Routes, opts); n <= 0 {
			b.Fatalf("unexpected byte estimate %d", n)
		}
	}
}

func BenchmarkCIDRSetContains_64(b *testing.B) {
	benchCIDRSetContains(b, 64)
}

func BenchmarkCIDRSetContains_1000(b *testing.B) {
	benchCIDRSetContains(b, 1000)
}

func benchCIDRSetContains(b *testing.B, count int) {
	b.Helper()
	pfxs := make([]netip.Prefix, count)
	for i := range count {
		pfxs[i] = netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.0/24", (i*2)/256, (i*2)%256))
	}
	set := NewCIDRSet(pfxs)
	hit := netip.MustParseAddr(fmt.Sprintf("10.%d.%d.42", ((count-1)*2)/256, ((count-1)*2)%256))
	miss := netip.MustParseAddr("192.0.2.1")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !set.Contains(hit) || set.Contains(miss) {
			b.Fatal("unexpected CIDRSet result")
		}
	}
}

func BenchmarkKeySetContains_Inline4(b *testing.B) {
	benchKeySetContains(b, 4)
}

func BenchmarkKeySetContains_Map64(b *testing.B) {
	benchKeySetContains(b, 64)
}

func benchKeySetContains(b *testing.B, count int) {
	b.Helper()
	digests := make([][32]byte, count)
	for i := range count {
		digests[i] = sha256.Sum256(fmt.Appendf(nil, "bench-key-%d", i))
	}
	ks := NewKeySetFromDigests(digests)
	target := digests[count-1]
	miss := sha256.Sum256([]byte("bench-key-missing"))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !ks.ContainsDigest(target) || ks.ContainsDigest(miss) {
			b.Fatal("unexpected KeySet result")
		}
	}
}

// BenchmarkBuilderCommitSingleRouteChange_10000Routes measures an incremental
// Builder sync pass over 10,000 routes where exactly one route changes content,
// the counterpart of re-running BenchmarkBuild_10000Routes on every update.
func BenchmarkBuilderCommitSingleRouteChange_10000Routes(b *testing.B) {
	routes := benchRoutes(b, 10000, false)
	builder := NewBuilder(BuilderOptions{OmitClaimedUsernames: true})
	builder.Begin()
	for i := range routes {
		builder.Set(routes[i], uint64(i+1))
	}
	if plan := builder.Commit(); plan.AcceptedRoutes != len(routes) {
		b.Fatalf("warmup accepted=%d", plan.AcceptedRoutes)
	}
	target := len(routes) / 2
	variants := [2]Route{routes[target], routes[target]}
	for v := range variants {
		rules := slices.Clone(variants[v].Rules)
		rules[0].Backend = fmt.Sprintf("sshd-variant-%d.ns-0.svc:22", v)
		variants[v].Rules = rules
	}
	version := uint64(len(routes) + 1)
	opts := ShardOptions{}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		version++
		routes[target] = variants[version%2]
		builder.Begin()
		for i := range routes {
			v := uint64(i + 1)
			if i == target {
				v = version
			}
			builder.Set(routes[i], v)
		}
		plan := builder.Commit()
		if plan.AcceptedRoutes != len(routes) || builder.ChangedShardMaskSince(builder.Rev()-1) == 0 {
			b.Fatalf("accepted=%d", plan.AcceptedRoutes)
		}
		if builder.EstimateRouteEntriesBytes(opts) <= 0 {
			b.Fatal("empty estimate")
		}
	}
}
