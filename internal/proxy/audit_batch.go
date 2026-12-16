package proxy

import (
	"errors"
	"io"
	"sync"
	"syscall"
)

// auditBatchMaxBytes bounds how much upstream output may be queued (and thus
// coalesced into a single recording frame) ahead of the audited writer.
const auditBatchMaxBytes = 64 * 1024

type adaptiveIOBuf struct {
	initSize    int
	bufPtr      *[]byte
	pool        *sync.Pool
	isBulk      bool
	fullStreak  int
	smallStreak int
}

func newAdaptiveIOBuf(initSize int) adaptiveIOBuf {
	bufPtr, pool := acquireIOBuf(initSize)
	return adaptiveIOBuf{
		initSize: initSize,
		bufPtr:   bufPtr,
		pool:     pool,
		isBulk:   initSize >= bulkIOBufSize,
	}
}

func (b *adaptiveIOBuf) slice() []byte {
	return *b.bufPtr
}

func (b *adaptiveIOBuf) observe(n int) {
	curLen := len(*b.bufPtr)
	if !b.isBulk {
		if n == curLen {
			b.fullStreak++
			if b.fullStreak >= promoteFullReads {
				b.pool.Put(b.bufPtr)
				b.bufPtr, b.pool = acquireIOBuf(bulkIOBufSize)
				b.isBulk = true
				b.fullStreak = 0
				b.smallStreak = 0
			}
		} else {
			b.fullStreak = 0
		}
		return
	}
	if n < demoteReadThreshold {
		b.smallStreak++
		if b.smallStreak >= demoteSmallReads {
			b.pool.Put(b.bufPtr)
			b.bufPtr, b.pool = acquireIOBuf(b.initSize)
			b.isBulk = false
			b.smallStreak = 0
			b.fullStreak = 0
		}
	} else {
		b.smallStreak = 0
	}
}

func (b *adaptiveIOBuf) release() {
	if b.bufPtr != nil && b.pool != nil {
		b.pool.Put(b.bufPtr)
		b.bufPtr = nil
		b.pool = nil
	}
}

func waitReadableIfSocket(r io.Reader) {
	sc, ok := r.(syscall.Conn)
	if !ok {
		return
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return
	}
	waited := false
	_ = rc.Read(func(uintptr) bool {
		if !waited {
			waited = true
			return false
		}
		return true
	})
}

// coalescingPipe is a bounded single-producer/single-consumer byte queue.
// The producer appends whatever it reads; the consumer takes everything queued
// so far in one swap. When the consumer (audit write + downstream write) is
// slower than the producer, data naturally accumulates into larger batches,
// reducing recording write syscalls/IOPS without adding any latency when idle.
type coalescingPipe struct {
	mu      sync.Mutex
	cond    sync.Cond
	buf     []byte
	eof     bool
	err     error
	stopped bool
}

func newCoalescingPipe() *coalescingPipe {
	bufPtr := mediumIOBufPool.Get().(*[]byte)
	p := &coalescingPipe{buf: (*bufPtr)[:0]}
	p.cond.L = &p.mu
	return p
}

func returnMediumPoolSlice(b []byte) {
	if cap(b) == mediumIOBufSize {
		full := b[:mediumIOBufSize]
		mediumIOBufPool.Put(&full)
	}
}

// put queues b, blocking while the queue is full. It returns false once the
// consumer has stopped.
func (p *coalescingPipe) put(b []byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for !p.stopped && len(p.buf) > 0 && len(p.buf)+len(b) > auditBatchMaxBytes {
		p.cond.Wait()
	}
	if p.stopped {
		return false
	}
	p.buf = append(p.buf, b...)
	p.cond.Broadcast()
	return true
}

// closeWithError marks the producer side finished; err == nil or io.EOF is a
// clean end of stream.
func (p *coalescingPipe) closeWithError(err error) {
	p.mu.Lock()
	p.eof = true
	if err != nil && !errors.Is(err, io.EOF) {
		p.err = err
	}
	p.cond.Broadcast()
	p.mu.Unlock()
}

// take waits for queued data and swaps it out, handing spare back as the new
// queue buffer. It returns (nil, err) once the producer is done and the queue
// is drained.
func (p *coalescingPipe) take(spare []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.buf) == 0 && !p.eof {
		p.cond.Wait()
	}
	if len(p.buf) == 0 {
		return nil, p.err
	}
	out := p.buf
	p.buf = spare[:0]
	p.cond.Broadcast()
	return out, nil
}

// stop unblocks the producer permanently.
func (p *coalescingPipe) stop() []byte {
	p.mu.Lock()
	p.stopped = true
	rem := p.buf
	p.buf = nil
	p.cond.Broadcast()
	p.mu.Unlock()
	return rem
}

func copyAuditedCoalescedWithTouch(dst io.Writer, src io.Reader, rec *SessionRecorder, onData func()) error {
	p := newCoalescingPipe()
	sparePtr := mediumIOBufPool.Get().(*[]byte)
	spare := (*sparePtr)[:0]

	go func() {
		waitReadableIfSocket(src)
		ab := newAdaptiveIOBuf(smallIOBufSize)
		defer ab.release()
		for {
			buf := ab.slice()
			n, err := src.Read(buf)
			if n > 0 {
				if !p.put(buf[:n]) {
					return
				}
				ab.observe(n)
			}
			if err != nil {
				p.closeWithError(err)
				return
			}
		}
	}()
	defer func() {
		rem := p.stop()
		returnMediumPoolSlice(rem)
		returnMediumPoolSlice(spare)
	}()

	for {
		nextSpare := spare
		spare = nil
		batch, err := p.take(nextSpare)
		if batch == nil {
			spare = nextSpare
			return err
		}
		if _, werr := rec.Write(batch); werr != nil {
			returnMediumPoolSlice(batch)
			return werr
		}
		if werr := writeAll(dst, batch); werr != nil {
			returnMediumPoolSlice(batch)
			return werr
		}
		if onData != nil {
			onData()
		}
		// Bound retained memory: drop oversized buffers after bulk bursts.
		if cap(batch) > auditBatchMaxBytes*2 {
			batch = make([]byte, 0, mediumIOBufSize)
		}
		spare = batch
	}
}
