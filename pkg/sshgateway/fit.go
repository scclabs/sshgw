package sshgateway

import "fmt"

// ShardZeroHeadroomBytes is reserved in every shard bucket for the shard-0
// gateway header (gateway CIDR ACLs and rate-limit line). CRD validation bounds
// that header well below this value.
const ShardZeroHeadroomBytes = 16 * 1024

// fitShardBuckets guarantees plan.Routes fits within MaxConfigShards shards of
// DefaultMaxShardBytes. The global MaxTotalConfigBytes admission in Build does
// not see hash skew between buckets nor keysets repeated across buckets, so a
// single crowded bucket could otherwise make MarshalSharded fail for the whole
// gateway and freeze every route (including revocations) on stale config.
//
// Overflowing buckets reject their newest routes (whole route, like any other
// Build problem) with ReasonConfigTooLarge until every bucket fits. Rejected
// routes keep their usernames reserved in plan.ClaimedUsernames.
func fitShardBuckets(plan *Plan) {
	if len(plan.Routes) == 0 {
		return
	}
	const budget = DefaultMaxShardBytes - ShardZeroHeadroomBytes
	// Fast path: estimates are only used to skip exact marshaling of buckets
	// that are clearly far below the budget.
	if EstimateRouteEntriesBytes(plan.Routes, ShardOptions{}) <= budget/2 {
		return
	}

	buckets := make([][]int, MaxConfigShards)
	for i := range plan.Routes {
		idx := ShardIndexForKey(ShardKey(plan.Routes[i]), MaxConfigShards)
		buckets[idx] = append(buckets[idx], i)
	}

	rejected := map[string]struct{}{}
	scratch := make([]RouteEntry, 0, 64)
	for b := range buckets {
		for {
			scratch = scratch[:0]
			newest := ""
			for _, i := range buckets[b] {
				e := plan.Routes[i]
				if _, gone := rejected[e.RouteKey]; gone {
					continue
				}
				scratch = append(scratch, e)
				newest = e.RouteKey
			}
			if len(scratch) == 0 {
				break
			}
			if EstimateRouteEntriesBytes(scratch, ShardOptions{}) <= budget/2 {
				break
			}
			data, err := MarshalShard(b, MaxConfigShards, ShardOptions{}, scratch)
			// Marshal errors are not size problems: leave them to MarshalSharded.
			if err != nil || len(data) <= budget {
				break
			}
			// Entries without a route identity cannot be attributed; stop and
			// let MarshalSharded report the overflow as before.
			if newest == "" {
				break
			}
			rejected[newest] = struct{}{}
		}
	}
	if len(rejected) == 0 {
		return
	}

	kept := plan.Routes[:0]
	for _, e := range plan.Routes {
		if _, gone := rejected[e.RouteKey]; gone {
			continue
		}
		kept = append(kept, e)
	}
	clear(plan.Routes[len(kept):])
	plan.Routes = kept
	for rk := range rejected {
		plan.Problems[rk] = Problem{
			Reason: ReasonConfigTooLarge,
			Message: fmt.Sprintf(
				"adding this route would grow its gateway config shard past %d bytes",
				budget,
			),
		}
		plan.AcceptedRoutes--
	}
}
