//go:build linux

package proxy

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const inotifyDirMask = unix.IN_MOVED_TO |
	unix.IN_CREATE |
	unix.IN_DELETE |
	unix.IN_CLOSE_WRITE |
	unix.IN_ATTRIB |
	unix.IN_DELETE_SELF |
	unix.IN_MOVE_SELF

func statFileStamp(fullPath, name string) (fileStatStamp, bool) {
	var st unix.Stat_t
	if err := unix.Stat(fullPath, &st); err != nil {
		return fileStatStamp{}, false
	}
	return fileStatStamp{
		name:        name,
		size:        st.Size,
		modTimeNano: st.Mtim.Nano(),
		dev:         st.Dev,
		ino:         st.Ino,
	}, true
}

type dirWatcher struct {
	inotifyFD int
	wakeR     int
	wakeW     int
	targets   []watchTarget
	wdToMask  map[int32]watchMask
	pathToWD  map[string]int32
	pollFds   [2]unix.PollFd
	evBuf     [4096]byte
	wakeBuf   [64]byte
	closeOnce sync.Once
}

func newDirWatcher(targets []watchTarget) (*dirWatcher, error) {
	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	var pipeFds [2]int
	if err := unix.Pipe2(pipeFds[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		_ = unix.Close(ifd)
		return nil, err
	}
	w := &dirWatcher{
		inotifyFD: ifd,
		wakeR:     pipeFds[0],
		wakeW:     pipeFds[1],
		targets:   mergeWatchTargets(targets),
		wdToMask:  make(map[int32]watchMask, len(targets)*2),
		pathToWD:  make(map[string]int32, len(targets)*2),
	}
	w.pollFds[0] = unix.PollFd{Fd: int32(ifd), Events: unix.POLLIN}
	w.pollFds[1] = unix.PollFd{Fd: int32(pipeFds[0]), Events: unix.POLLIN}
	w.syncWatches()
	return w, nil
}

func (w *dirWatcher) syncWatches() {
	type desiredWatch struct {
		evMask uint32
		mask   watchMask
	}
	desired := make(map[string]desiredWatch, len(w.targets))
	for _, tgt := range w.targets {
		watchDir := tgt.dir
		evMask := uint32(inotifyDirMask)
		if info, err := os.Stat(watchDir); err != nil || !info.IsDir() {
			watchDir = nearestExistingDir(tgt.dir)
			evMask = unix.IN_CREATE | unix.IN_MOVED_TO | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF
		}
		if watchDir == "" {
			continue
		}
		prev := desired[watchDir]
		prev.evMask |= evMask
		prev.mask |= tgt.mask
		desired[watchDir] = prev
	}

	for pathKey, wd := range w.pathToWD {
		if want, keep := desired[pathKey]; keep {
			w.wdToMask[wd] = want.mask
			continue
		}
		_, _ = unix.InotifyRmWatch(w.inotifyFD, uint32(wd))
		delete(w.pathToWD, pathKey)
		delete(w.wdToMask, wd)
	}

	for watchDir, want := range desired {
		if _, exists := w.pathToWD[watchDir]; exists {
			continue
		}
		wdInt, err := unix.InotifyAddWatch(w.inotifyFD, watchDir, want.evMask)
		if err != nil {
			continue
		}
		wd := int32(wdInt)
		w.pathToWD[watchDir] = wd
		w.wdToMask[wd] = want.mask
	}
}

func nearestExistingDir(target string) string {
	cur := filepath.Clean(target)
	for {
		if info, err := os.Stat(cur); err == nil && info.IsDir() {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

func (w *dirWatcher) wait(timeout time.Duration) (watchMask, bool, error) {
	timeoutMs := -1
	if timeout == 0 {
		timeoutMs = 0
	} else if timeout > 0 {
		ms := int(timeout.Milliseconds())
		if ms <= 0 {
			ms = 1
		}
		timeoutMs = ms
	}

	w.pollFds[0].Revents = 0
	w.pollFds[1].Revents = 0
	for {
		n, err := unix.Poll(w.pollFds[:], timeoutMs)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, false, err
		}
		if n == 0 {
			return 0, false, nil
		}
		break
	}

	if w.pollFds[1].Revents&(unix.POLLIN|unix.POLLERR|unix.POLLHUP) != 0 {
		_, _ = unix.Read(w.wakeR, w.wakeBuf[:])
		return 0, true, nil
	}

	if w.pollFds[0].Revents&unix.POLLIN == 0 {
		return 0, false, nil
	}

	mask, needSync, readErr := w.drainInotify()
	if needSync {
		w.syncWatches()
	}
	return mask, false, readErr
}

func (w *dirWatcher) drainInotify() (watchMask, bool, error) {
	var outMask watchMask
	needSync := false
	for {
		n, err := unix.Read(w.inotifyFD, w.evBuf[:])
		if n > 0 {
			off := 0
			for off+unix.SizeofInotifyEvent <= n {
				wd := int32(binary.LittleEndian.Uint32(w.evBuf[off : off+4]))
				evMask := binary.LittleEndian.Uint32(w.evBuf[off+4 : off+8])
				nameLen := int(binary.LittleEndian.Uint32(w.evBuf[off+12 : off+16]))
				step := unix.SizeofInotifyEvent + nameLen
				if off+step > n {
					break
				}
				if m, ok := w.wdToMask[wd]; ok {
					outMask |= m
				} else {
					outMask |= watchAll
				}
				if evMask&(unix.IN_CREATE|unix.IN_MOVED_TO|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_IGNORED) != 0 {
					needSync = true
				}
				if evMask&unix.IN_IGNORED != 0 {
					delete(w.wdToMask, wd)
					for p, oldWD := range w.pathToWD {
						if oldWD == wd {
							delete(w.pathToWD, p)
						}
					}
				}
				off += step
			}
			continue
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			return outMask, needSync, nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return outMask, needSync, err
	}
}

func (w *dirWatcher) wake() {
	if w == nil {
		return
	}
	var one [1]byte
	one[0] = 1
	_, _ = unix.Write(w.wakeW, one[:])
}

func (w *dirWatcher) Close() {
	if w == nil {
		return
	}
	w.closeOnce.Do(func() {
		_ = unix.Close(w.inotifyFD)
		_ = unix.Close(w.wakeR)
		_ = unix.Close(w.wakeW)
	})
}
