//go:build !linux && !darwin

package proxy

import (
	"os"
	"sync"
	"time"
)

func statFileStamp(fullPath, name string) (fileStatStamp, bool) {
	info, err := os.Stat(fullPath)
	if err != nil {
		return fileStatStamp{}, false
	}
	return fileStatStamp{
		name:        name,
		size:        info.Size(),
		modTimeNano: info.ModTime().UnixNano(),
	}, true
}

type dirWatcher struct {
	wakeCh    chan struct{}
	closeOnce sync.Once
}

func newDirWatcher(_ []watchTarget) (*dirWatcher, error) {
	return &dirWatcher{wakeCh: make(chan struct{}, 1)}, nil
}

func (w *dirWatcher) wait(timeout time.Duration) (watchMask, bool, error) {
	if timeout == 0 {
		select {
		case <-w.wakeCh:
			return 0, true, nil
		default:
			return 0, false, nil
		}
	}
	waitDur := timeout
	if waitDur < 0 || waitDur > 2*time.Second {
		waitDur = 2 * time.Second
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-w.wakeCh:
		return 0, true, nil
	case <-timer.C:
		return watchAll, false, nil
	}
}

func (w *dirWatcher) wake() {
	if w == nil {
		return
	}
	select {
	case w.wakeCh <- struct{}{}:
	default:
	}
}

func (w *dirWatcher) Close() {
	if w == nil {
		return
	}
	w.closeOnce.Do(func() {
		close(w.wakeCh)
	})
}
