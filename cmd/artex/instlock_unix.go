//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

// lockFile 用 flock(LOCK_EX|LOCK_NB) 取非阻塞独占锁；进程退出时 OS 自动释放。
func lockFile(f *os.File) (func(), error) {
	fd := int(f.Fd())
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errInstanceLocked
		}
		return nil, err
	}
	return func() {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
	}, nil
}
