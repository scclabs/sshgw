package sshgateway

import (
	"fmt"
	"testing"
	"time"
)

// TestBuildRejectsNewestRoutesInOverflowingShardBucket covers a tenant (or
// innocent hash skew) concentrating routes in one shard bucket: the total stays
// far below MaxTotalConfigBytes, yet one bucket cannot fit at MaxConfigShards.
// Build must reject only the newest routes in that bucket so the rest of the
// gateway (including revocations) keeps being programmed.
func TestBuildRejectsNewestRoutesInOverflowingShardBucket(t *testing.T) {
	host := hostKey(t)
	const target = 7
	var users []string
	for i := 0; len(users) < 60; i++ {
		u := fmt.Sprintf("u%d", i)
		if ShardIndexForKey(u, MaxConfigShards) == target {
			users = append(users, u)
		}
	}
	// One route in another bucket that must stay served.
	other := ""
	for i := 0; other == ""; i++ {
		u := fmt.Sprintf("o%d", i)
		if ShardIndexForKey(u, MaxConfigShards) != target {
			other = u
		}
	}

	routes := make([]Route, 0, len(users)+1)
	routes = append(routes, route("ns", "other", time.Unix(0, 0), Rule{
		Usernames: []string{other}, AuthorizedKeys: []string{clientKey(t)},
		Backend: testBackend, BackendUser: testBackendUser, HostKey: host,
	}))
	for i, u := range users {
		keys := make([]string, 0, MaxAuthorizedKeysPerRule)
		for range MaxAuthorizedKeysPerRule {
			keys = append(keys, clientKey(t))
		}
		routes = append(routes, route("ns", fmt.Sprintf("r%02d", i), time.Unix(int64(i+1), 0), Rule{
			Usernames: []string{u}, AuthorizedKeys: keys,
			Backend: testBackend, BackendUser: testBackendUser, HostKey: host,
		}))
	}

	plan := Build(routes)
	if len(plan.Problems) == 0 {
		t.Fatal("expected ConfigTooLarge problems for the overflowing bucket")
	}
	for k, p := range plan.Problems {
		if p.Reason != ReasonConfigTooLarge {
			t.Errorf("problem %s reason = %q, want %q", k, p.Reason, ReasonConfigTooLarge)
		}
	}
	if _, bad := plan.Problems["ns/other"]; bad {
		t.Fatal("route in a different bucket must not be rejected")
	}
	if _, bad := plan.Problems["ns/r00"]; bad {
		t.Fatal("oldest route in the overflowing bucket must stay served")
	}
	// Rejected routes are the newest ones: once a route is rejected every
	// newer route in the bucket is rejected too.
	firstRejected := -1
	for i := range users {
		_, bad := plan.Problems[fmt.Sprintf("ns/r%02d", i)]
		if bad && firstRejected < 0 {
			firstRejected = i
		}
		if !bad && firstRejected >= 0 {
			t.Fatalf("route r%02d served after older r%02d was rejected", i, firstRejected)
		}
	}
	if got, want := plan.AcceptedRoutes, len(routes)-len(plan.Problems); got != want {
		t.Errorf("AcceptedRoutes = %d, want %d", got, want)
	}
	for _, e := range plan.Routes {
		if _, bad := plan.Problems[e.RouteKey]; bad {
			t.Fatalf("rejected route %s still has entries", e.RouteKey)
		}
	}
	// Rejected routes keep their usernames reserved.
	for i, u := range users {
		if _, bad := plan.Problems[fmt.Sprintf("ns/r%02d", i)]; bad && !plan.ClaimedUsernames[u] {
			t.Fatalf("rejected route username %q not reserved", u)
		}
	}

	shards, err := MarshalSharded(plan, DefaultMaxShardBytes)
	if err != nil {
		t.Fatalf("MarshalSharded after fit: %v", err)
	}
	if len(shards) == 0 {
		t.Fatal("no shards")
	}
}
