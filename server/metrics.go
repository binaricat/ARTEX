package server

import (
	"fmt"
	"net/http"
	"strings"
)

// P1-5: Prometheus 文本格式的运维指标端点。此前健康只有 /api/health 的布尔位，
// 长期运行时想知道「LLM 池里哪个配置熔断了、现在有多少模型调用在飞、拦截审批
// 堋了多少条、保留策略最近清了多少」都得翻日志。全部指标从已有内存态/DB 读，
// 不引入新依赖；auth 与其它 /api 路由一致。
//
// 命名遵循 Prometheus 惯例（artex_ 前缀，snake_case，_count 后缀）。

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	gauge := func(name, help string, value any) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %v\n", name, help, name, name, value)
	}

	// 构建信息（一个恒定 1 的 info gauge，label 承载版本——Prometheus 惯例）。
	fmt.Fprintf(&b, "# HELP artex_build_info Build version.\n# TYPE artex_build_info gauge\n")
	fmt.Fprintf(&b, "artex_build_info{version=%q} 1\n", BuildVersion)

	// LLM 池：链上每个配置一行（状态/失败/熔断），加一个启用位。
	pool := s.llmPoolStatus()
	gauge("artex_llm_pool_enabled", "LLM failover pool enabled", boolGauge(pool["enabled"].(bool)))
	if chain, ok := pool["chain"].([]LLMPoolMemberStatus); ok {
		fmt.Fprintf(&b, "# HELP artex_llm_pool_member LLM pool member state (state: 0=ok 1=degraded 2=tripped).\n")
		fmt.Fprintf(&b, "# TYPE artex_llm_pool_member gauge\n")
		for _, m := range chain {
			state := 0
			switch m.State {
			case "degraded":
				state = 1
			case "tripped":
				state = 2
			}
			fmt.Fprintf(&b, "artex_llm_pool_member{profile_id=%q,name=%q,model=%q,active=%v,state=%q} %d\n",
				m.ProfileID, sanitizeLabel(m.Name), sanitizeLabel(m.Model), boolGauge(m.Active), m.State, state)
			fmt.Fprintf(&b, "artex_llm_pool_member_fails{profile_id=%q} %d\n", m.ProfileID, m.Fails)
			fmt.Fprintf(&b, "artex_llm_pool_member_trips{profile_id=%q} %d\n", m.ProfileID, m.Trips)
		}
	}

	// 引擎：正在飞的 LLM 调用（planner/worker/main-agent 的真实模型调用数）。
	inflight := int64(0)
	s.engine.llmCalls.Range(func(_, v any) bool {
		inflight += *v.(*int64)
		return true
	})
	gauge("artex_engine_llm_calls_inflight", "In-flight LLM provider calls across all tasks", inflight)

	// 拦截审批队列深度（pending ask 条数）。
	if s.m != nil && s.m.pg != nil {
		if pending, err := s.m.pg.ListPendingIntercepts(); err == nil {
			gauge("artex_intercept_pending", "Intercept ask entries awaiting a decision", len(pending))
		}
	}

	// 任务运行态：从内存态统计（不走 DB，避免指标请求打库）。
	running, paused, queued := 0, 0, 0
	s.m.mu.RLock()
	for _, t := range s.m.tasks {
		switch {
		case t.Queued:
			queued++
		case t.Paused:
			paused++
		default:
			running++
		}
	}
	s.m.mu.RUnlock()
	gauge("artex_tasks_running", "Tasks currently running (in-memory state)", running)
	gauge("artex_tasks_paused", "Tasks paused", paused)
	gauge("artex_tasks_queued", "Tasks queued by concurrency admission", queued)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func boolGauge(v bool) int {
	if v {
		return 1
	}
	return 0
}

// sanitizeLabel 把 label 值里的反斜杠/引号/换行转义（Prometheus 文本格式要求），
// 并按 rune 截断到 120，避免超长模型名把 scrape 撑爆。
func sanitizeLabel(s string) string {
	if len([]rune(s)) > 120 {
		s = string([]rune(s)[:120])
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\t", ` `)
	return r.Replace(s)
}
