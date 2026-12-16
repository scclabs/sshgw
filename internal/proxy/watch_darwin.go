//go:build darwin

package proxy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const kqueueVnodeFlags = unix.NOTE_WRITE |
	unix.NOTE_DELETE |
	unix.NOTE_RENAME |
	unix.NOTE_EXTEND |
	unix.NOTE_ATTRIB |
	unix.NOTE_LINK

func statFileStamp(fullPath, name string) (fileStatStamp, bool) {
	var st unix.Stat_t
	if err := unix.Stat(fullPath, &st); err != nil {
		return fileStatStamp{}, false
	}
	return fileStatStamp{
		name:        name,
		size:        st.Size,
		modTimeNano: st.Mtim.Sec*1e9 + st.Mtim.Nsec,
		dev:         uint64(st.Dev),
		ino:         st.Ino,
	}, true
}

type darwinWatchEntry struct {
	path  string
	mask  watchMask
	isDir bool
	dev   uint64
	ino   uint64
}

type dirWatcher struct {
	kq        int
	wakeR     int
	wakeW     int
	targets   []watchTarget
	fdInfo    map[int]darwinWatchEntry
	pathToFD  map[string]int
	events    [64]unix.Kevent_t
	wakeBuf   [64]byte
	zeroTS    unix.Timespec
	ts        unix.Timespec
	closeOnce sync.Once
}

func newDirWatcher(targets []watchTarget) (*dirWatcher, error) {
	kq, err := unix.Kqueue()
	if err != nil {
		return nil, err
	}
	_, _ = unix.FcntlInt(uintptr(kq), unix.F_SETFD, unix.FD_CLOEXEC)

	var pipeFds [2]int
	if err := unix.Pipe(pipeFds[:]); err != nil {
		_ = unix.Close(kq)
		return nil, err
	}
	for _, pfd := range pipeFds {
		_, _ = unix.FcntlInt(uintptr(pfd), unix.F_SETFD, unix.FD_CLOEXEC)
		_ = unix.SetNonblock(pfd, true)
	}

	var wakeReg [1]unix.Kevent_t
	wakeReg[0] = unix.Kevent_t{
		Ident:  uint64(pipeFds[0]),
		Filter: unix.EVFILT_READ,
		Flags:  unix.EV_ADD | unix.EV_ENABLE | unix.EV_CLEAR,
	}
	if _, err := unix.Kevent(kq, wakeReg[:], nil, nil); err != nil {
		_ = unix.Close(pipeFds[0])
		_ = unix.Close(pipeFds[1])
		_ = unix.Close(kq)
		return nil, err
	}

	w := &dirWatcher{
		kq:       kq,
		wakeR:    pipeFds[0],
		wakeW:    pipeFds[1],
		targets:  mergeWatchTargets(targets),
		fdInfo:   make(map[int]darwinWatchEntry, 64),
		pathToFD: make(map[string]int, 64),
	}
	w.syncWatches()
	return w, nil
}

func (w *dirWatcher) syncWatches() {
	desired := make(map[string]darwinWatchEntry, 32)
	for _, tgt := range w.targets {
		dirPath := tgt.dir
		info, err := os.Stat(dirPath)
		if err != nil || !info.IsDir() {
			if anc := nearestExistingDirDarwin(dirPath); anc != "" {
				w.mergeDesired(desired, anc, tgt.mask, true)
			}
			continue
		}
		w.mergeDesired(desired, dirPath, tgt.mask, true)

		entries, readErr := os.ReadDir(dirPath)
		if readErr != nil {
			continue
		}
		added := 0
		for _, entry := range entries {
			if added >= maxWatchedFilesPerDir {
				break
			}
			name := entry.Name()
			if !shouldWatchDarwinChild(name, tgt.mask) {
				continue
			}
			child := filepath.Join(dirPath, name)
			w.mergeDesired(desired, child, tgt.mask, entry.IsDir())
			added++
		}
	}

	for pathKey, fd := range w.pathToFD {
		if entry, keep := desired[pathKey]; keep {
			old := w.fdInfo[fd]
			var st unix.Stat_t
			if unix.Stat(pathKey, &st) == nil && uint64(st.Dev) == old.dev && st.Ino == old.ino {
				old.mask = entry.mask
				w.fdInfo[fd] = old
				continue
			}
		}
		w.removeFD(fd, pathKey)
	}
	for pathKey, entry := range desired {
		if _, ok := w.pathToFD[pathKey]; ok {
			continue
		}
		w.addPathWatch(pathKey, entry)
	}
}

func (w *dirWatcher) mergeDesired(m map[string]darwinWatchEntry, pathKey string, mask watchMask, isDir bool) {
	if prev, exists := m[pathKey]; exists {
		prev.mask |= mask
		prev.isDir = prev.isDir || isDir
		m[pathKey] = prev
		return
	}
	m[pathKey] = darwinWatchEntry{path: pathKey, mask: mask, isDir: isDir}
}

func shouldWatchDarwinChild(name string, mask watchMask) bool {
	if name == "..data" {
		return true
	}
	if strings.HasPrefix(name, ".") {
		return false
	}
	if mask&watchConfig != 0 && strings.HasPrefix(name, "routes-") && strings.HasSuffix(name, ".dat") {
		return true
	}
	if mask&watchHostKeys != 0 && strings.HasPrefix(name, hostKeyFilePrefix) && !strings.HasSuffix(name, ".pub") {
		return true
	}
	return mask&watchIdentity != 0
}

func nearestExistingDirDarwin(target string) string {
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

func (w *dirWatcher) addPathWatch(pathKey string, entry darwinWatchEntry) {
	fd, err := unix.Open(pathKey, unix.O_EVTONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return
	}
	entry.dev = uint64(st.Dev)
	entry.ino = st.Ino
	var reg [1]unix.Kevent_t
	reg[0] = unix.Kevent_t{
		Ident:  uint64(fd),
		Filter: unix.EVFILT_VNODE,
		Flags:  unix.EV_ADD | unix.EV_ENABLE | unix.EV_CLEAR,
		Fflags: kqueueVnodeFlags,
	}
	if _, err := unix.Kevent(w.kq, reg[:], nil, nil); err != nil {
		_ = unix.Close(fd)
		return
	}
	w.fdInfo[fd] = entry
	w.pathToFD[pathKey] = fd
}

func (w *dirWatcher) removeFD(fd int, pathKey string) {
	delete(w.fdInfo, fd)
	delete(w.pathToFD, pathKey)
	_ = unix.Close(fd)
}

func (w *dirWatcher) wait(timeout time.Duration) (watchMask, bool, error) {
	var tsp *unix.Timespec
	switch {
	case timeout == 0:
		tsp = &w.zeroTS
	case timeout > 0:
		w.ts = unix.NsecToTimespec(timeout.Nanoseconds())
		tsp = &w.ts
	}

	var n int
	for {
		var err error
		n, err = unix.Kevent(w.kq, nil, w.events[:], tsp)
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

	var outMask watchMask
	needSync := false
	for i := range n {
		ev := w.events[i]
		if ev.Filter == unix.EVFILT_READ && int(ev.Ident) == w.wakeR {
			_, _ = unix.Read(w.wakeR, w.wakeBuf[:])
			return 0, true, nil
		}
		if ev.Filter != unix.EVFILT_VNODE {
			continue
		}
		fd := int(ev.Ident)
		if entry, ok := w.fdInfo[fd]; ok {
			outMask |= entry.mask
			if !entry.isDir && (ev.Fflags&(unix.NOTE_DELETE|unix.NOTE_RENAME)) != 0 {
				w.removeFD(fd, entry.path)
				needSync = true
			} else if entry.isDir || (ev.Fflags&(unix.NOTE_DELETE|unix.NOTE_RENAME|unix.NOTE_LINK)) != 0 {
				needSync = true
			}
		} else {
			outMask |= watchAll
			needSync = true
		}
	}
	if needSync {
		w.syncWatches()
	}
	return outMask, false, nil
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
		for fd := range w.fdInfo {
			_ = unix.Close(fd)
		}
		clear(w.fdInfo)
		clear(w.pathToFD)
		_ = unix.Close(w.kq)
		_ = unix.Close(w.wakeR)
		_ = unix.Close(w.wakeW)
	})
}
