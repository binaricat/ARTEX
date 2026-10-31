package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// errInstanceLocked 表示数据目录已被另一个 artex 进程独占。
var errInstanceLocked = errors.New("data dir locked by another instance")

// lockFileName 是单实例锁文件名；放在 data 目录里，与运行数据同生命周期。
const lockFileName = "artex.lock"

// acquireInstanceLock 取得数据目录的独占锁。
//
// 为什么必须在打开 store 之前做：2026-10-31 实测过一次事故——两个 artex 同时跑，
// 抢不到端口的那个会先执行 server.New() → restoreTaskRuntimes() →
// ResetRunningIntents()，把**正在运行的那个实例**手里的 running 意图重置成 open，
// 然后才在 ListenAndServe 发现端口被占而退出；start.bat 随后 60s 一次重启它，形成
// 172 次 bind 失败 / 93 次异常退出的循环，同一意图被反复重置、被多个 worker 重复
// 执行、终态写入报 state changed concurrently。锁必须在任何 store/engine 初始化之前
// 拿到，第二个实例才可能"什么都没碰就退出"。
//
// 返回的 release 必须延迟调用；取不到锁时返回 errInstanceLocked。
func acquireInstanceLock(dataDir string) (func(), error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, lockFileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	release, err := lockFile(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	// 记下持有者 PID 只为排障可读；互斥依据是 OS 锁本身（进程死亡自动释放）。
	_ = f.Truncate(0)
	_, _ = f.WriteAt([]byte(fmt.Sprintf("%d\n", os.Getpid())), 0)
	return func() {
		release()
		_ = f.Close()
	}, nil
}
