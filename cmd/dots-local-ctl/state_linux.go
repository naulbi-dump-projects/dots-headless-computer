package main

import (
	"errors"
	"syscall"
)

// O_PATH only obtains a metadata handle. In particular we never read the
// existing marker or any account registration, even when it contains data.
const oPath = 0x200000

type diskControl struct {
	dir, lock int
	uid       uint32
}

// The parent is a trusted directory descriptor. Production walks fixed,
// administrator-owned parent directories; tests pass a private temp directory.
func openDiskControl(parent int, uid uint32, exclusive bool) (*diskControl, error) {
	dir, err := syscall.Openat(parent, "dots-control",
		syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("private control directory unavailable")
	}
	st := &diskControl{dir: dir, lock: -1, uid: uid}
	fail := func() (*diskControl, error) {
		st.close()
		return nil, errors.New("invalid or busy private control directory")
	}
	info, err := metadata(dir)
	if err != nil || info.Uid != uid || info.Mode != syscall.S_IFDIR|0700 {
		return fail()
	}
	if !exclusive {
		return st, nil
	}
	st.lock, err = syscall.Openat(dir, "lock",
		syscall.O_RDWR|syscall.O_CREAT|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return fail()
	}
	info, err = metadata(st.lock)
	if err != nil || !privateFile(info, uid) {
		return fail()
	}
	if syscall.Flock(st.lock, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return fail()
	}
	return st, nil
}

func metadata(fd int) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	err := syscall.Fstat(fd, &st)
	return st, err
}

func privateFile(st syscall.Stat_t, uid uint32) bool {
	return st.Uid == uid && st.Mode == syscall.S_IFREG|0600 && st.Nlink == 1
}

func (s *diskControl) close() {
	if s.lock >= 0 {
		_ = syscall.Close(s.lock)
		s.lock = -1
	}
	if s.dir >= 0 {
		_ = syscall.Close(s.dir)
		s.dir = -1
	}
}

func (s *diskControl) marker() (bool, error) {
	fd, err := syscall.Openat(s.dir, "enabled", oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, errors.New("workspace marker metadata unavailable")
	}
	defer syscall.Close(fd)
	info, err := metadata(fd)
	if err != nil || !privateFile(info, s.uid) {
		return false, errors.New("invalid workspace marker")
	}
	return true, nil
}

func (s *diskControl) disarm() error {
	if s.lock < 0 {
		return errors.New("exclusive lock required")
	}
	present, err := s.marker()
	if err != nil {
		return err
	}
	if present {
		// The root-owned private directory and lock exclude unprivileged
		// changes; no symlink is followed and only the marker is removed.
		if syscall.Unlinkat(s.dir, "enabled") != nil {
			return errors.New("unable to remove workspace marker")
		}
	}
	if syscall.Fsync(s.dir) != nil {
		return errors.New("workspace state sync failed")
	}
	return nil
}

func openSystemControl(exclusive bool) (controlState, error) {
	dir, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("private control parent unavailable")
	}
	for i, name := range []string{"/", "var", "lib"} {
		if i > 0 {
			next, e := syscall.Openat(dir, name,
				syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
			_ = syscall.Close(dir)
			if e != nil {
				return nil, errors.New("private control parent unavailable")
			}
			dir = next
		}
		info, e := metadata(dir)
		if e != nil || info.Uid != 0 || info.Mode&0022 != 0 {
			_ = syscall.Close(dir)
			return nil, errors.New("untrusted control parent")
		}
	}
	defer syscall.Close(dir)
	return openDiskControl(dir, 0, exclusive)
}
