/*
Copyright 2026 scclabs.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package sshgateway

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestForwardingPolicyOperations(t *testing.T) {
	t.Parallel()

	none := ForwardingPolicy{}
	localOnly := ForwardingPolicy{LocalLoopback: true}
	remoteOnly := ForwardingPolicy{RemoteLoopback: true}
	agentOnly := ForwardingPolicy{Agent: true}
	all := ForwardingPolicy{LocalLoopback: true, RemoteLoopback: true, Agent: true}

	if none.Any() || none.RequiresDedicatedUpstream() || none.Bits() != 0 {
		t.Fatalf("empty ForwardingPolicy unexpected state: %+v", none)
	}
	if !localOnly.Any() || localOnly.RequiresDedicatedUpstream() {
		t.Fatalf("localOnly should allow mux and report Any=true: %+v", localOnly)
	}
	if !remoteOnly.RequiresDedicatedUpstream() || !agentOnly.RequiresDedicatedUpstream() {
		t.Fatalf("remote and agent must require dedicated upstream")
	}

	if got := all.Intersect(localOnly); got != localOnly {
		t.Fatalf("all.Intersect(localOnly) = %+v, want %+v", got, localOnly)
	}
	if got := localOnly.Intersect(remoteOnly); got != none {
		t.Fatalf("localOnly.Intersect(remoteOnly) = %+v, want none", got)
	}

	if !all.RevokedRelativeTo(localOnly) {
		t.Fatal("narrowing all -> localOnly must report RevokedRelativeTo=true")
	}
	if localOnly.RevokedRelativeTo(all) {
		t.Fatal("widening localOnly -> all must report RevokedRelativeTo=false")
	}
	if localOnly.RevokedRelativeTo(localOnly) {
		t.Fatal("unchanged policy must report RevokedRelativeTo=false")
	}
	if !agentOnly.RevokedRelativeTo(none) {
		t.Fatal("disabling agent must report RevokedRelativeTo=true")
	}
}

func TestForwardingShardAndBinaryRoundTrip(t *testing.T) {
	t.Parallel()

	_, cLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	cPub, err := ParsePublicKey(cLine)
	if err != nil {
		t.Fatal(err)
	}
	hk := hostKey(t)
	wireB64 := base64.StdEncoding.EncodeToString(cPub.Marshal())

	entries := []RouteEntry{
		{
			Usernames:   []string{"u-none"},
			Backend:     "10.0.0.1:22",
			BackendUser: testBackendUser,
			WireKeysB64: []string{wireB64},
			HostKeyLine: AuthorizedKeyLine(hk),
		},
		{
			Usernames:          []string{"u-all"},
			Backend:            "10.0.0.2:22",
			BackendUser:        testBackendUser,
			WireKeysB64:        []string{wireB64},
			HostKeyLine:        AuthorizedKeyLine(hk),
			RequireHardwareKey: true,
			Forwarding:         ForwardingPolicy{LocalLoopback: true, RemoteLoopback: true, Agent: true},
		},
		{
			Usernames:   []string{"u-local"},
			Backend:     "10.0.0.3:22",
			BackendUser: testBackendUser,
			WireKeysB64: []string{wireB64},
			HostKeyLine: AuthorizedKeyLine(hk),
			Forwarding:  ForwardingPolicy{LocalLoopback: true},
		},
	}

	// Binary shard round-trip.
	rawBin, err := MarshalBinaryShard(0, 1, 7, ShardOptions{}, entries)
	if err != nil {
		t.Fatalf("MarshalBinaryShard: %v", err)
	}
	bs, err := OpenBinaryShard(rawBin)
	if err != nil {
		t.Fatalf("OpenBinaryShard: %v", err)
	}
	for _, tc := range []struct {
		user   string
		wantHW bool
		want   ForwardingPolicy
	}{
		{"u-none", false, ForwardingPolicy{}},
		{"u-all", true, ForwardingPolicy{LocalLoopback: true, RemoteLoopback: true, Agent: true}},
		{"u-local", false, ForwardingPolicy{LocalLoopback: true}},
	} {
		ref, ok := bs.LookupUser(tc.user)
		if !ok {
			t.Fatalf("LookupUser(%s) = false", tc.user)
		}
		if got := bs.RequireHardwareKey(ref); got != tc.wantHW {
			t.Fatalf("BinaryShard.RequireHardwareKey(%s) = %v, want %v", tc.user, got, tc.wantHW)
		}
		if got := bs.Forwarding(ref); got != tc.want {
			t.Fatalf("BinaryShard.Forwarding(%s) = %+v, want %+v", tc.user, got, tc.want)
		}
	}

	// Compact TSV round-trip.
	rawTSV, err := MarshalShard(0, 1, ShardOptions{}, entries)
	if err != nil {
		t.Fatalf("MarshalShard: %v", err)
	}
	shard, err := CompileShard(rawTSV, 0)
	if err != nil {
		t.Fatalf("CompileShard: %v", err)
	}
	if shard.PrimaryUsers["u-none"].Forwarding != (ForwardingPolicy{}) {
		t.Fatalf("TSV u-none forwarding = %+v, want empty", shard.PrimaryUsers["u-none"].Forwarding)
	}
	wantAll := ForwardingPolicy{LocalLoopback: true, RemoteLoopback: true, Agent: true}
	if !shard.PrimaryUsers["u-all"].RequireHardwareKey || shard.PrimaryUsers["u-all"].Forwarding != wantAll {
		t.Fatalf("TSV u-all mismatch: hw=%v fwd=%+v",
			shard.PrimaryUsers["u-all"].RequireHardwareKey, shard.PrimaryUsers["u-all"].Forwarding)
	}
	if shard.PrimaryUsers["u-local"].Forwarding != (ForwardingPolicy{LocalLoopback: true}) {
		t.Fatalf("TSV u-local forwarding = %+v, want local-only", shard.PrimaryUsers["u-local"].Forwarding)
	}

	// Unknown flag in TSV (with valid recomputed SHA-256 header) must fail closed.
	_, body, ok := strings.Cut(string(rawTSV), "\n")
	if !ok {
		t.Fatal("missing shard header newline")
	}
	corruptedBody := strings.Replace(body, "hw,fl,fr,fa", "hw,bogus", 1)
	if corruptedBody == body {
		t.Fatal("expected hw,fl,fr,fa in TSV shard body")
	}
	sum := sha256.Sum256([]byte(corruptedBody))
	corrupted := hex.EncodeToString(sum[:]) + "\n" + corruptedBody
	if _, err := CompileShard([]byte(corrupted), 0); err == nil {
		t.Fatal("CompileShard accepted unknown route flag")
	}
}

func TestBuildAndDeltaBuilderForwardingIntersection(t *testing.T) {
	t.Parallel()

	_, cLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	hk := hostKey(t)

	route := Route{
		Namespace: "team-a",
		Name:      "devbox",
		Rules: []Rule{{
			Usernames:      []string{testUserAlice},
			AuthorizedKeys: []string{cLine},
			Backend:        "10.0.0.10:22",
			BackendUser:    testBackendUser,
			HostKey:        hk,
			Forwarding:     ForwardingPolicy{LocalLoopback: true, RemoteLoopback: true, Agent: true},
		}},
	}

	// Gateway ceiling restricts to local only.
	ceiling := ForwardingPolicy{LocalLoopback: true}
	plan := BuildWithOptions([]Route{route}, BuildOptions{ForwardingCeiling: ceiling})
	if len(plan.Routes) != 1 {
		t.Fatalf("len(plan.Routes) = %d, want 1", len(plan.Routes))
	}
	if plan.Routes[0].Forwarding != ceiling {
		t.Fatalf("BuildWithOptions forwarding = %+v, want %+v", plan.Routes[0].Forwarding, ceiling)
	}

	// Builder + DeltaBuilder detect forwarding-only updates.
	allFwd := ForwardingPolicy{LocalLoopback: true, RemoteLoopback: true, Agent: true}
	b := NewBuilder(BuilderOptions{ForwardingCeiling: allFwd})
	b.Begin()
	b.Set(route, 1)
	plan1 := b.Commit()

	db := NewDeltaBuilder(1)
	_, changed := db.UpsertRoute(plan1.Routes[0])
	if !changed {
		t.Fatal("initial DeltaBuilder.UpsertRoute must report changed=true")
	}

	// Revoke agent forwarding without changing keys/backend/usernames.
	route2 := route
	route2.Rules = []Rule{route.Rules[0]}
	route2.Rules[0].Forwarding = ForwardingPolicy{LocalLoopback: true, RemoteLoopback: true}
	b.Begin()
	b.Set(route2, 2)
	plan2 := b.Commit()
	_, changed = db.UpsertRoute(plan2.Routes[0])
	if !changed {
		t.Fatal("forwarding-only change must report changed=true in DeltaBuilder.UpsertRoute")
	}
	if plan2.Routes[0].Forwarding != route2.Rules[0].Forwarding {
		t.Fatalf("updated forwarding = %+v, want %+v", plan2.Routes[0].Forwarding, route2.Rules[0].Forwarding)
	}
}
