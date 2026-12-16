//go:build unix

package proxy

import (
	"fmt"
	"io"
	"os"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

var activeMmapRegions atomic.Int64

type mmapRegion struct {
	data   []byte
	refs   atomic.Int64
	unmap  bool
	closed atomic.Bool
}

func mmapReadOnlyFile(f *os.File, size int) (*mmapRegion, error) {
	if size <= 0 {
		return nil, fmt.Errorf("mmap file: invalid size %d", size)
	}
	mapped, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return nil, fmt.Errorf("mmap file anon: %w", err)
	}
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, int64(size)), mapped); err != nil {
		_ = unix.Munmap(mapped)
		return nil, fmt.Errorf("read binary shard into anon mmap: %w", err)
	}
	if err := unix.Mprotect(mapped, unix.PROT_READ); err != nil {
		_ = unix.Munmap(mapped)
		return nil, fmt.Errorf("mprotect file anon read-only: %w", err)
	}
	reg := &mmapRegion{data: mapped, unmap: true}
	reg.refs.Store(1)
	activeMmapRegions.Add(1)
	return reg, nil
}

func mmapAnonReadOnly(src []byte) (*mmapRegion, error) {
	if len(src) == 0 {
		return nil, fmt.Errorf("mmap anon: empty payload")
	}
	mapped, err := unix.Mmap(-1, 0, len(src), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return nil, fmt.Errorf("mmap anon: %w", err)
	}
	copy(mapped, src)
	if err := unix.Mprotect(mapped, unix.PROT_READ); err != nil {
		_ = unix.Munmap(mapped)
		return nil, fmt.Errorf("mprotect anon read-only: %w", err)
	}
	reg := &mmapRegion{data: mapped, unmap: true}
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
	if r.unmap && len(r.data) > 0 {
		_ = unix.Munmap(r.data)
		activeMmapRegions.Add(-1)
	}
	r.data = nil
}
