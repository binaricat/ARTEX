package server

import (
	"log"
	"time"
)

// retentionInterval 是审计类表保留策略的执行间隔。清理本身很轻（只碰超过阈值
// 的旧行），但全表 UPDATE 在历史积压大时第一次会慢，所以启动即跑一次，
// 之后按 6 小时节流。
const retentionInterval = 6 * time.Hour

// startRetentionWorker 启动 llm_records / activity 的保留期清理。
//
// 背景：这两个表此前只有"删除任务"时才顺带清行，长期运行会无限增长
// （2026-11-01 实测 llm_records 3 GB / 1.3 万行，activity 57 万行 / 510 MB）。
// 阈值从 settings 读取，默认：报文保留 3 天、整行保留 30 天、activity 保留 30 天；
// 对应键分别设 0 可单独关闭。日志只在真的清理到行时打一行，避免每 6 小时刷屏。
func (s *Server) startRetentionWorker() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[retention] 清理循环异常退出: %v", r)
			}
		}()
		pg.RunRetention(s.ctx, retentionInterval)
	}()
}
