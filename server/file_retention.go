package server

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

// 文件保留策略（P0-3）：db.Prune 只清 PG 里的审计行，磁盘上的 tasks/、transcripts/
// 没有任何保留期 —— 实测 2026-11-21：data/ 6.6 GB（tasks 3.4 GB + traffic 1.7 GB +
// transcripts 1.5 GB），其中大头全部挂在终态任务上（task5 1.5 GB、task2 1.0 GB）。
// 这里补上磁盘侧的保留期：终态（done/failed/timeout，pgdb.IsTerminal 单一真源）
// 且超过保留天数的工作目录与 exp<id>-*.jsonl 转录按 DeleteTask 的同款 staged
// rename→commit 机制删除（先挪 .delete-staging 再整体 RemoveAll，中途崩溃可回滚，
// 不会留下半删状态）。运行中/created 任务、活跃对话、以及未超期的终态任务一律不动。
//
// 阈值从 settings 表读取（与 db.RetentionFromSettings 同款），键名：
//
//	task_file_retention_days  终态任务目录+转录保留天数，默认 30；0=关闭
//	（traffic 按主机归属、与任务是多对多，不在此处清理；sessions 目录本身 0 MB。）
//
// 清理跑在 retention worker 的同一 6 小时节拍上（见 retention_worker.go）。

const fileRetentionStagingRoot = ".file-retention-staging"

// fileRetentionPolicy 是一次磁盘清理的输入。
type fileRetentionPolicy struct {
	TaskFileKeepDays int
}

func (s *Server) fileRetentionPolicyFromSettings() fileRetentionPolicy {
	p := fileRetentionPolicy{TaskFileKeepDays: 30}
	if s.m == nil || s.m.pg == nil {
		return p
	}
	read := func(key string, dst *int) {
		v, ok, err := s.m.pg.GetSetting(key)
		if err != nil || !ok {
			return
		}
		n, convErr := strconv.Atoi(v)
		if convErr != nil || n < 0 {
			log.Printf("[retention] 设置 %s=%q 非法，沿用默认 %d", key, v, *dst)
			return
		}
		*dst = n
	}
	read("task_file_retention_days", &p.TaskFileKeepDays)
	return p
}

// pruneTerminalTaskFiles 对「终态且超过保留期」的任务执行磁盘清理。返回删除的
// 任务目录数。只依赖数据库行 + 磁盘状态，不触碰 Manager 内存态：被清任务在
// ListTasks 里仍是终态行（与“历史归档可查询”一致），只是工作文件不在了；
// 若之后用户点删除任务，stageTaskFiles 对已消失路径是 no-op，行为安全。
func (s *Server) pruneTerminalTaskFiles(ctx context.Context, keepDays int) (int, error) {
	if keepDays <= 0 || s.m == nil || s.m.pg == nil {
		return 0, nil
	}
	cutoff := time.Now().AddDate(0, 0, -keepDays)
	tasks, err := s.m.pg.ListTasks()
	if err != nil {
		return 0, err
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	default:
	}
	removed := 0
	for _, t := range tasks {
		if ctx.Err() != nil {
			return removed, ctx.Err()
		}
		if !pgdb.IsTerminal(t.Status) {
			continue
		}
		if t.CompletedAt == nil || t.CompletedAt.After(cutoff) {
			// 终态行没有完成时间（老数据/手工改库）：退回目录 mtime，缺失则跳过。
			fi, err := os.Stat(filepath.Join(s.m.dir, "tasks", strconv.FormatInt(t.ID, 10)))
			if t.CompletedAt != nil || err != nil || fi.ModTime().After(cutoff) {
				continue
			}
		}
		taskID := strconv.FormatInt(t.ID, 10)
		n, err := s.removeTaskFilesStaged(taskID, t.ExplorationID)
		if err != nil {
			log.Printf("[retention] 终态任务 %s 文件清理失败（下轮重试）: %v", taskID, err)
			continue
		}
		if n > 0 {
			log.Printf("[retention] 终态任务 %s 已超 %d 天保留期，清理工作目录+转录（%d 项）", taskID, keepDays, n)
			removed++
		}
	}
	return removed, nil
}

// removeTaskFilesStaged 把任务目录 + exp<expid>-* 转录挪进专属暂存目录并整体删除。
// 复用 DeleteTask 的 staging 语义：所有 rename 成功才算 staged，任何一步失败都
// 原样搬回；commit 之后即不可回滚（与任务删除路径完全一致）。
func (s *Server) removeTaskFilesStaged(taskID string, expID int64) (int, error) {
	stage, err := stageTaskFiles(s.m.dir, taskID, expID)
	if err != nil {
		return 0, err
	}
	if stage.deleted {
		// 没有任何可清理目标（目录/转录不存在）时 stage 无暂存目录，no-op。
		if stage.stageDir == "" {
			return 0, nil
		}
		if err := stage.commit(); err != nil {
			return 0, err
		}
	}
	return len(stage.moves), nil
}

// runFileRetention 执行一轮磁盘保留清理；错误聚合打日志，不影响 DB 侧清理。
func (s *Server) runFileRetention(ctx context.Context) {
	p := s.fileRetentionPolicyFromSettings()
	if p.TaskFileKeepDays <= 0 {
		return
	}
	start := time.Now()
	n, err := s.pruneTerminalTaskFiles(ctx, p.TaskFileKeepDays)
	if err != nil && ctx.Err() == nil {
		log.Printf("[retention] 磁盘清理失败: %v", err)
		return
	}
	if n > 0 {
		log.Printf("[retention] 磁盘清理完成(耗时 %s): 终态任务文件清理 %d 个任务目录", time.Since(start).Round(time.Second), n)
	}
}
