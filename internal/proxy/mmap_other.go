//go:build !unix

package proxy

import (
	"fmt"
	"io"
	"os"
	"slices"
	"sync/atomic"
)

var activeMmapRegions atomic.Int64

type mmapRegion struct {
	data   []byte
	refs   atomic.Int64
	closed atomic.Bool
}

func mmapReadOnlyFile(f *os.File, size int) (*mmapRegion, error) {
	if size <= 0 {
		return nil, fmt.Errorf("read binary shard: invalid size %d", size)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, err
	}
	reg := &mmapRegion{data: buf}
	reg.refs.Store(1)
	activeMmapRegions.Add(1)
	return reg, nil
}

func mmapAnonReadOnly(src []byte) (*mmapRegion, error) {
	if len(src) == 0 {
		return nil, fmt.Errorf("read binary shard: empty payload")
	}
	reg := &mmapRegion{data: slices.Clone(src)}
	reg.refs.Store(1)
	activeMmapRegions.Add(1)
	return reg, nil
}

func (r *mmapRegion) retain() {
	if r == nil {
		return
	}
	r.refs.Add(1)
}

func (r *mmapRegion) release() {
	if r == nil {
		return
	}
	if r.refs.Add(-1) != 0 {
		return
	}
	if !r.closed.CompareAndSwap(false, true) {
		return
	}
	activeMmapRegions.Add(-1)
	r.data = nil
}
