package proxy

import (
	"errors"
	"io"
	"sync"
)

// auditBatchMaxBytes bounds how much upstream output may be queued (and thus
// coalesced into a single recording frame) ahead of the audited writer.
const auditBatchMaxBytes = 64 * 1024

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
	p := &coalescingPipe{buf: make([]byte, 0, mediumIOBufSize)}
	p.cond.L = &p.mu
	return p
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
func (p *coalescingPipe) stop() {
	p.mu.Lock()
	p.stopped = true
	p.cond.Broadcast()
	p.mu.Unlock()
}

// copyAuditedCoalesced copies upstream stdout to dst. Every byte is recorded by
// rec BEFORE it is forwarded (fail-closed): a recording failure stops the copy
// before any unrecorded output reaches the client. A helper goroutine reads
// from src; it exits once src is closed, which bridgeSession always guarantees.
func copyAuditedCoalesced(dst io.Writer, src io.Reader, rec *SessionRecorder) error {
	return copyAuditedCoalescedWithTouch(dst, src, rec, nil)
}

func copyAuditedCoalescedWithTouch(dst io.Writer, src io.Reader, rec *SessionRecorder, onData func()) error {
	p := newCoalescingPipe()
	go func() {
		bufPtr, pool := acquireIOBuf(bulkIOBufSize)
		defer pool.Put(bufPtr)
		buf := *bufPtr
		for {
			n, err := src.Read(buf)
			if n > 0 && !p.put(buf[:n]) {
				return
			}
			if err != nil {
				p.closeWithError(err)
				return
			}
		}
	}()
	defer p.stop()

	spare := make([]byte, 0, mediumIOBufSize)
	for {
		batch, err := p.take(spare)
		if batch == nil {
			return err
		}
		if _, werr := rec.Write(batch); werr != nil {
			return werr
		}
		if werr := writeAll(dst, batch); werr != nil {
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
