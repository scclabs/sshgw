package proxy

import (
	"path/filepath"
	"slices"
	"time"
)

type watchMask uint8

const (
	watchConfig   watchMask = 1 << 0
	watchHostKeys watchMask = 1 << 1
	watchIdentity watchMask = 1 << 2
	watchAll      watchMask = watchConfig | watchHostKeys | watchIdentity

	defaultFallbackResyncInterval = 5 * time.Minute
	maxWatchedFilesPerDir         = 256
)

type watchTarget struct {
	dir  string
	mask watchMask
}

type fileStatStamp struct {
	name        string
	size        int64
	modTimeNano int64
	dev         uint64
	ino         uint64
}

func mergeWatchTargets(targets []watchTarget) []watchTarget {
	if len(targets) == 0 {
		return nil
	}
	merged := make([]watchTarget, 0, len(targets))
	for _, t := range targets {
		if t.dir == "" || t.mask == 0 {
			continue
		}
		cleanDir := filepath.Clean(t.dir)
		idx := slices.IndexFunc(merged, func(cur watchTarget) bool {
			return cur.dir == cleanDir
		})
		if idx >= 0 {
			merged[idx].mask |= t.mask
			continue
		}
		merged = append(merged, watchTarget{dir: cleanDir, mask: t.mask})
	}
	return merged
}
