package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func controlFixture(t *testing.T) (int, string) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "dots-control")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	return fd, path
}

func TestControlStateNoRecordRead(t *testing.T) {
	parent, path := controlFixture(t)
	open := func(exclusive bool) *diskControl {
		t.Helper()
		st, err := openDiskControl(parent, uint32(os.Getuid()), exclusive)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(st.close)
		return st
	}
	// The contents must not be interpreted by the local controller.
	marker := filepath.Join(path, "enabled")
	other := filepath.Join(path, "unrelated")
	if os.WriteFile(marker, []byte{0xff, 0}, 0600) != nil || os.WriteFile(other, []byte("untouched"), 0600) != nil {
		t.Fatal("create marker")
	}
	read := open(false)
	if present, err := read.marker(); err != nil || !present {
		t.Fatal("valid marker missing")
	}
	if read.disarm() == nil {
		t.Fatal("disarmed without lock")
	}
	if _, err := os.Lstat(filepath.Join(path, "lock")); !os.IsNotExist(err) {
		t.Fatal("status created state")
	}

	write := open(true)
	if busy, err := openDiskControl(parent, uint32(os.Getuid()), true); err == nil {
		busy.close()
		t.Fatal("second lock acquired")
	}
	if err := write.disarm(); err != nil {
		t.Fatal(err)
	}
	if present, err := write.marker(); err != nil || present {
		t.Fatal("disarm did not remove marker")
	}
	if data, err := os.ReadFile(other); err != nil || string(data) != "untouched" {
		t.Fatal("disarm affected unrelated file")
	}
	if err := write.disarm(); err != nil {
		t.Fatal("repeated disarm failed")
	}
	write.close()
	open(true)
}

func TestControlRejectsUnsafeState(t *testing.T) {
	for _, kind := range []string{"dir-mode", "dir-link", "owner", "lock-mode", "lock-link", "lock-hardlink", "lock-fifo"} {
		t.Run(kind, func(t *testing.T) {
			parent, path := controlFixture(t)
			uid := uint32(os.Getuid())
			lock := filepath.Join(path, "lock")
			if err := os.WriteFile(filepath.Join(path, "other"), []byte("opaque"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "dir-mode":
				if err := os.Chmod(path, 0777); err != nil {
					t.Fatal(err)
				}
			case "dir-link":
				other := path + "-other"
				if os.Rename(path, other) != nil || os.Symlink(other, path) != nil {
					t.Fatal("directory link")
				}
			case "owner":
				uid++
			case "lock-mode":
				if os.WriteFile(lock, nil, 0666) != nil || os.Chmod(lock, 0666) != nil {
					t.Fatal("lock mode")
				}
			case "lock-link":
				if err := os.Symlink(filepath.Join(path, "other"), lock); err != nil {
					t.Fatal(err)
				}
			case "lock-hardlink":
				if err := os.Link(filepath.Join(path, "other"), lock); err != nil {
					t.Fatal(err)
				}
			case "lock-fifo":
				if err := syscall.Mkfifo(lock, 0600); err != nil {
					t.Fatal(err)
				}
			}
			st, err := openDiskControl(parent, uid, true)
			if err == nil {
				st.close()
				t.Fatal("unsafe control accepted")
			}
		})
	}
}

func TestControlRejectsUnsafeMarkerWithoutTouchingIt(t *testing.T) {
	for _, kind := range []string{"link", "mode", "directory", "hardlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			parent, path := controlFixture(t)
			marker := filepath.Join(path, "enabled")
			other := filepath.Join(path, "other")
			if err := os.WriteFile(other, []byte("opaque"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "link":
				if os.Symlink(other, marker) != nil {
					t.Fatal("link")
				}
			case "mode":
				if os.WriteFile(marker, nil, 0644) != nil {
					t.Fatal("marker mode")
				}
			case "directory":
				if os.Mkdir(marker, 0700) != nil {
					t.Fatal("directory")
				}
			case "hardlink":
				if os.Link(other, marker) != nil {
					t.Fatal("hardlink")
				}
			case "fifo":
				if syscall.Mkfifo(marker, 0600) != nil {
					t.Fatal("fifo")
				}
			}
			st, err := openDiskControl(parent, uint32(os.Getuid()), true)
			if err != nil {
				t.Fatal(err)
			}
			defer st.close()
			if _, err := st.marker(); err == nil || st.disarm() == nil {
				t.Fatal("unsafe marker accepted")
			}
			if _, err := os.Lstat(marker); err != nil {
				t.Fatal("invalid marker modified")
			}
			if data, err := os.ReadFile(other); err != nil || string(data) != "opaque" {
				t.Fatal("unrelated file modified")
			}
		})
	}
}
