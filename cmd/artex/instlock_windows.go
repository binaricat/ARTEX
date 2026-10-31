//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// lockFile 用 LockFileEx 取非阻塞独占锁；进程退出（含崩溃）时 OS 自动释放。
func lockFile(f *os.File) (func(), error) {
	h := windows.Handle(f.Fd())
	ol := new(windows.Overlapped)
	err := windows.LockFileEx(h,
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, ol)
	if err != nil {
		return nil, errInstanceLocked
	}
	return func() {
		_ = windows.UnlockFileEx(h, 0, 1, 0, new(windows.Overlapped))
	}, nil
}
