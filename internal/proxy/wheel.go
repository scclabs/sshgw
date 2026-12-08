package proxy

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	wheelShards      = 64
	wheelSlotCount   = 512
	wheelSlotMask    = wheelSlotCount - 1
	wheelTickDefault = 20 * time.Millisecond
)

type wheelReason uint8

const (
	wheelReasonNone wheelReason = iota
	wheelReasonIdle
	wheelReasonExpired
)

type wheelCallback func(reason wheelReason)

type wheelEntry struct {
	id               uint64
	shardIdx         uint64
	idleTimeoutNano  int64
	expiresAtNano    int64
	lastActivityNano atomic.Int64
	targetTick       int64
	slotIdx          int
	slotPos          int
	removed          bool
	onFire           wheelCallback
}

// Touch updates the connection's last-activity timestamp lock-free.
func (e *wheelEntry) Touch() {
	if e == nil {
		return
	}
	e.lastActivityNano.Store(time.Now().UnixNano())
}

type wheelShard struct {
	mu    sync.Mutex
	byID  map[uint64]*wheelEntry
	slots [wheelSlotCount][]*wheelEntry
}

// connTimerWheel is a shared 64-shard hashed timing wheel backed by a single
// background goroutine, managing both per-connection idle timeouts and
// active-session route expiresAt revocation without per-connection goroutines.
type connTimerWheel struct {
	tickInterval time.Duration
	baseNano     atomic.Int64
	curTick      atomic.Int64
	activeCount  atomic.Int64

	shards [wheelShards]wheelShard

	mu      sync.Mutex
	started bool
	stopped bool
	notify  chan struct{}
	stopCh  chan struct{}
	doneCh  chan struct{}
}

func newConnTimerWheel(tickInterval time.Duration) *connTimerWheel {
	if tickInterval <= 0 {
		tickInterval = wheelTickDefault
	}
	nowNano := time.Now().UnixNano()
	w := &connTimerWheel{
		tickInterval: tickInterval,
		notify:       make(chan struct{}, 1),
		stopCh:       make(chan struct{}),
		doneCh:       make(chan struct{}),
	}
	w.baseNano.Store(nowNano)
	for i := range w.shards {
		w.shards[i].byID = make(map[uint64]*wheelEntry, 8)
	}
	return w
}

func (w *connTimerWheel) ensureStarted() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return false
	}
	if !w.started {
		w.started = true
		go w.run()
	}
	return true
}

// Stop terminates the wheel's background goroutine and drops remaining entries.
func (w *connTimerWheel) Stop() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.stopped {
		wasStarted := w.started
		w.mu.Unlock()
		if wasStarted {
			<-w.doneCh
		}
		return
	}
	w.stopped = true
	wasStarted := w.started
	close(w.stopCh)
	w.mu.Unlock()

	if wasStarted {
		<-w.doneCh
	}
	for i := range w.shards {
		sh := &w.shards[i]
		sh.mu.Lock()
		clear(sh.byID)
		for s := range sh.slots {
			sh.slots[s] = nil
		}
		sh.mu.Unlock()
	}
	w.activeCount.Store(0)
}

func (w *connTimerWheel) signalWake() {
	select {
	case w.notify <- struct{}{}:
	default:
	}
}

func (w *connTimerWheel) nanoToTick(deadlineNano int64) int64 {
	tickNs := int64(w.tickInterval)
	rel := deadlineNano - w.baseNano.Load()
	if rel <= 0 {
		return 0
	}
	// Round up so timers never fire earlier than requested deadline.
	return (rel + tickNs - 1) / tickNs
}

func computeTargetTick(w *connTimerWheel, lastActNano, idleNano, expNano int64) int64 {
	var bestNano int64
	if idleNano > 0 {
		bestNano = lastActNano + idleNano
	}
	if expNano > 0 && (bestNano == 0 || expNano < bestNano) {
		bestNano = expNano
	}
	cur := w.curTick.Load()
	target := w.nanoToTick(bestNano)
	// Keep at least cur+2 so an entry is never inserted into a slot currently
	// being swept by advanceAndSweep for tick cur+1.
	if target <= cur+1 {
		return cur + 2
	}
	return target
}

// Register adds a connection timer handle to the timing wheel when idleTimeout > 0
// or expiresAtUnix > 0. Returning nil indicates neither timer is configured.
func (w *connTimerWheel) Register(
	id uint64,
	idleTimeout time.Duration,
	expiresAtUnix int64,
	onFire wheelCallback,
) *wheelEntry {
	if w == nil || onFire == nil {
		return nil
	}
	if idleTimeout <= 0 && expiresAtUnix <= 0 {
		return nil
	}
	if !w.ensureStarted() {
		return nil
	}
	nowNano := time.Now().UnixNano()
	var expNano int64
	if expiresAtUnix > 0 {
		expNano = expiresAtUnix * int64(time.Second)
	}
	entry := &wheelEntry{
		id:              id,
		shardIdx:        id & (wheelShards - 1),
		idleTimeoutNano: idleTimeout.Nanoseconds(),
		expiresAtNano:   expNano,
		onFire:          onFire,
	}
	entry.lastActivityNano.Store(nowNano)

	sh := &w.shards[entry.shardIdx]
	sh.mu.Lock()
	if old, dup := sh.byID[id]; dup {
		sh.removeLocked(old)
	} else {
		w.activeCount.Add(1)
	}
	targetTick := computeTargetTick(w, nowNano, entry.idleTimeoutNano, entry.expiresAtNano)
	sh.byID[id] = entry
	sh.insertLocked(entry, targetTick)
	sh.mu.Unlock()

	w.signalWake()
	return entry
}

// UpdateExpiry updates an existing connection's route expiration deadline, or
// registers an expiration-only handle when entry is nil and expiresAtUnix > 0.
func (w *connTimerWheel) UpdateExpiry(id uint64, expiresAtUnix int64, idleTimeout time.Duration, onFire wheelCallback) {
	if w == nil {
		return
	}
	var expNano int64
	if expiresAtUnix > 0 {
		expNano = expiresAtUnix * int64(time.Second)
	}

	sh := &w.shards[id&(wheelShards-1)]
	sh.mu.Lock()
	entry, ok := sh.byID[id]
	if !ok {
		sh.mu.Unlock()
		if expNano > 0 && onFire != nil {
			_ = w.Register(id, idleTimeout, expiresAtUnix, onFire)
		}
		return
	}
	entry.expiresAtNano = expNano
	if entry.idleTimeoutNano <= 0 && expNano <= 0 {
		sh.removeLocked(entry)
		sh.mu.Unlock()
		w.activeCount.Add(-1)
		return
	}
	lastAct := entry.lastActivityNano.Load()
	newTick := computeTargetTick(w, lastAct, entry.idleTimeoutNano, entry.expiresAtNano)
	if newTick != entry.targetTick {
		sh.unlinkSlotLocked(entry)
		sh.insertLocked(entry, newTick)
	}
	sh.mu.Unlock()
	w.signalWake()
}

// Unregister removes a connection entry from the timing wheel cleanly.
func (w *connTimerWheel) Unregister(entry *wheelEntry) {
	if w == nil || entry == nil {
		return
	}
	sh := &w.shards[entry.shardIdx]
	sh.mu.Lock()
	if cur, ok := sh.byID[entry.id]; ok && cur == entry {
		sh.removeLocked(entry)
		sh.mu.Unlock()
		w.activeCount.Add(-1)
		return
	}
	sh.mu.Unlock()
}

func (sh *wheelShard) insertLocked(entry *wheelEntry, targetTick int64) {
	slot := int(targetTick & wheelSlotMask)
	entry.targetTick = targetTick
	entry.slotIdx = slot
	entry.slotPos = len(sh.slots[slot])
	sh.slots[slot] = append(sh.slots[slot], entry)
}

func (sh *wheelShard) unlinkSlotLocked(entry *wheelEntry) {
	slot := entry.slotIdx
	pos := entry.slotPos
	bucket := sh.slots[slot]
	if pos < 0 || pos >= len(bucket) || bucket[pos] != entry {
		return
	}
	last := len(bucket) - 1
	if pos != last {
		moved := bucket[last]
		bucket[pos] = moved
		moved.slotPos = pos
	}
	bucket[last] = nil
	bucket = bucket[:last]
	if len(bucket) == 0 && cap(bucket) > 64 {
		bucket = nil
	}
	sh.slots[slot] = bucket
	entry.slotPos = -1
}

func (sh *wheelShard) removeLocked(entry *wheelEntry) {
	entry.removed = true
	delete(sh.byID, entry.id)
	sh.unlinkSlotLocked(entry)
}

type wheelFiredItem struct {
	cb     wheelCallback
	reason wheelReason
}

func (w *connTimerWheel) run() {
	defer close(w.doneCh)

	var ticker *time.Ticker
	var tickCh <-chan time.Time
	defer func() {
		if ticker != nil {
			ticker.Stop()
		}
	}()

	for {
		if w.activeCount.Load() == 0 {
			if ticker != nil {
				ticker.Stop()
				ticker = nil
				tickCh = nil
			}
			select {
			case <-w.stopCh:
				return
			case <-w.notify:
				w.syncCurTickToNow()
				continue
			}
		}

		if ticker == nil {
			ticker = time.NewTicker(w.tickInterval)
			tickCh = ticker.C
		}

		select {
		case <-w.stopCh:
			return
		case <-w.notify:
			continue
		case <-tickCh:
			w.advanceAndSweep()
		}
	}
}

func (w *connTimerWheel) syncCurTickToNow() {
	nowTick := (time.Now().UnixNano() - w.baseNano.Load()) / int64(w.tickInterval)
	for {
		cur := w.curTick.Load()
		if nowTick <= cur {
			return
		}
		if w.curTick.CompareAndSwap(cur, nowTick) {
			return
		}
	}
}

func (w *connTimerWheel) advanceAndSweep() {
	nowNano := time.Now().UnixNano()
	targetTick := (nowNano - w.baseNano.Load()) / int64(w.tickInterval)
	cur := w.curTick.Load()
	if targetTick <= cur {
		return
	}
	// Cap catch-up sweep span to wheelSlotCount steps so a process pause checks
	// every slot once rather than looping millions of times.
	steps := targetTick - cur
	var fired []wheelFiredItem
	if steps >= wheelSlotCount {
		for s := range wheelSlotCount {
			fired = w.sweepSlot(s, targetTick, nowNano, fired)
		}
		w.curTick.Store(targetTick)
	} else {
		for t := cur + 1; t <= targetTick; t++ {
			fired = w.sweepSlot(int(t&wheelSlotMask), t, nowNano, fired)
		}
		w.curTick.Store(targetTick)
	}

	for _, item := range fired {
		item.cb(item.reason)
	}
}

func (w *connTimerWheel) sweepSlot(
	slot int,
	curTick, nowNano int64,
	fired []wheelFiredItem,
) []wheelFiredItem {
	for i := range w.shards {
		sh := &w.shards[i]
		sh.mu.Lock()
		bucket := sh.slots[slot]
		if len(bucket) == 0 {
			sh.mu.Unlock()
			continue
		}
		idx := 0
		for idx < len(sh.slots[slot]) {
			entry := sh.slots[slot][idx]
			if entry.targetTick > curTick {
				idx++
				continue
			}
			if reason := evalWheelEntry(entry, nowNano); reason != wheelReasonNone {
				cb := entry.onFire
				sh.removeLocked(entry)
				w.activeCount.Add(-1)
				if cb != nil {
					fired = append(fired, wheelFiredItem{cb: cb, reason: reason})
				}
				continue
			}
			// Activity moved the idle deadline into the future: reschedule in O(1).
			lastAct := entry.lastActivityNano.Load()
			newTick := computeTargetTick(w, lastAct, entry.idleTimeoutNano, entry.expiresAtNano)
			if newTick == curTick {
				newTick = curTick + 1
			}
			if int(newTick&wheelSlotMask) == slot {
				entry.targetTick = newTick
				idx++
				continue
			}
			sh.unlinkSlotLocked(entry)
			sh.insertLocked(entry, newTick)
		}
		sh.mu.Unlock()
	}
	return fired
}

func evalWheelEntry(entry *wheelEntry, nowNano int64) wheelReason {
	if entry.expiresAtNano > 0 && nowNano >= entry.expiresAtNano {
		return wheelReasonExpired
	}
	if entry.idleTimeoutNano > 0 && nowNano-entry.lastActivityNano.Load() >= entry.idleTimeoutNano {
		return wheelReasonIdle
	}
	return wheelReasonNone
}
