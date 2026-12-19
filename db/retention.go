package db

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"time"
)

// RetentionPolicy 描述本地审计类表的保留策略。零值表示"不处理"。
//
// 动机（2026-11-01）：llm_records 增长到 3 GB / 1.3 万行（平均每行 ~230 KB，因为
// request_body/response_body/raw_request/raw_response 存的是整轮 LLM 报文），
// activity 51 万行 / 510 MB。此前只有"删除任务"会顺带清行，长期运行没有任何
// 保留期，属于慢性的工程债。策略分两层：
//   - PayloadKeepDays 之后只清大字段、保留元数据（token/延迟/状态/错误）——
//     这些才是成本分析要用的，报文只是排障用；
//   - MaxAgeDays 之后整行删除。
type RetentionPolicy struct {
	// LLMPayloadKeepDays：llm_records 超过该天数的行清空四个大字段（0=不截断）。
	LLMPayloadKeepDays int
	// LLMMaxAgeDays：llm_records 超过该天数的行整行删除（0=不删除）。
	LLMMaxAgeDays int
	// ActivityMaxAgeDays：activity 超过该天数的行删除（0=不删除）。
	ActivityMaxAgeDays int
}

// RetentionResult 汇总一次清理的结果，供日志/测试断言。
type RetentionResult struct {
	LLMTrimmed    int64
	LLMDeleted    int64
	ActivityPrune int64
}

// Prune 执行一次保留策略。各步骤独立：某一步失败不影响其余步骤，错误聚合返回。
func (d *DB) Prune(ctx context.Context, p RetentionPolicy) (RetentionResult, error) {
	var res RetentionResult
	var firstErr error
	keep := func(step string, err error, n int64) {
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", step, err)
		}
		_ = n
	}

	if p.LLMPayloadKeepDays > 0 {
		n, err := d.trimLLMPayloads(ctx, p.LLMPayloadKeepDays)
		keep("trim llm payloads", err, n)
		res.LLMTrimmed = n
	}
	if p.LLMMaxAgeDays > 0 {
		n, err := d.deleteLLMRowsBefore(ctx, p.LLMMaxAgeDays)
		keep("delete llm rows", err, n)
		res.LLMDeleted = n
	}
	if p.ActivityMaxAgeDays > 0 {
		n, err := d.deleteActivityBefore(ctx, p.ActivityMaxAgeDays)
		keep("delete activity", err, n)
		res.ActivityPrune = n
	}
	return res, firstErr
}

// trimLLMPayloads 把早于 days 天的 llm_records 的四个大字段置空。
// 用 IS NOT NULL 过滤，只碰真有报文的行，避免无谓的全表更新。
func (d *DB) trimLLMPayloads(ctx context.Context, days int) (int64, error) {
	tag, err := d.ExecContext(ctx, `
UPDATE llm_records
   SET request_body = NULL, response_body = NULL, raw_request = NULL, raw_response = NULL
 WHERE ts < now() - make_interval(days => $1)
   AND (request_body IS NOT NULL OR response_body IS NOT NULL
        OR raw_request IS NOT NULL OR raw_response IS NOT NULL)`, days)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected()
}

func (d *DB) deleteLLMRowsBefore(ctx context.Context, days int) (int64, error) {
	tag, err := d.ExecContext(ctx,
		`DELETE FROM llm_records WHERE ts < now() - make_interval(days => $1)`, days)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected()
}

func (d *DB) deleteActivityBefore(ctx context.Context, days int) (int64, error) {
	tag, err := d.ExecContext(ctx,
		`DELETE FROM activity WHERE created_at < now() - make_interval(days => $1)`, days)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected()
}

// RetentionFromSettings 从 settings 表读取策略，缺失项用默认值。
// 键名（都接受 0 表示关闭该步骤）：
//
//	llm_record_payload_days   默认 3
//	llm_record_retention_days 默认 30
//	activity_retention_days   默认 30
func (d *DB) RetentionFromSettings() RetentionPolicy {
	p := RetentionPolicy{LLMPayloadKeepDays: 3, LLMMaxAgeDays: 30, ActivityMaxAgeDays: 30}
	read := func(key string, dst *int) {
		v, ok, err := d.GetSetting(key)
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
	read("llm_record_payload_days", &p.LLMPayloadKeepDays)
	read("llm_record_retention_days", &p.LLMMaxAgeDays)
	read("activity_retention_days", &p.ActivityMaxAgeDays)
	return p
}

// RunRetention 启动一个后台循环，每 interval 执行一次保留策略；启动时先跑一次。
// 账号/任务数据不动，只清审计类表，因此不需要用户确认。
func (d *DB) RunRetention(ctx context.Context, interval time.Duration) {
	run := func() {
		p := d.RetentionFromSettings()
		start := time.Now()
		res, err := d.Prune(ctx, p)
		if err != nil {
			log.Printf("[retention] 清理失败: %v", err)
		}
		if res.LLMTrimmed > 0 || res.LLMDeleted > 0 || res.ActivityPrune > 0 {
			log.Printf("[retention] 清理完成(耗时 %s): llm 截断报文=%d 行, 删除=%d 行, activity 删除=%d 行",
				time.Since(start).Round(time.Second), res.LLMTrimmed, res.LLMDeleted, res.ActivityPrune)
		}
	}
	run()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}
