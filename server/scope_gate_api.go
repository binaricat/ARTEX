package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// scopeGateAPI: 任务授权门的读/写端点。
//
//	GET  /api/tasks/{id}/scope-gate  → {enforced, authorization_basis, declared: [...]}
//	PUT  /api/tasks/{id}/scope-gate  → {enforced, authorization_basis}  （编辑后即时刷新强制集合）
type scopeGateStateReq struct {
	Enforced           bool   `json:"enforced"`
	AuthorizationBasis string `json:"authorization_basis"`
	// 可选：手动增删范围条目（source='manual'）。UI 用它完成「声明范围」这件事，
	// 不必再让 agent 侧工具代劳。Add 的条目在返回里带上新 id。
	Add    []scopeAddReq `json:"add"`
	Remove []int64       `json:"remove"`
	Reason string        `json:"reason"`
}

type scopeAddReq struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

func (s *Server) getScopeGate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var enforced bool
	var basis string
	if err := s.m.pg.QueryRow(`SELECT COALESCE(scope_enforced,false), COALESCE(authorization_basis,'') FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&enforced, &basis); err != nil {
		writeErr(w, 404, "task not found")
		return
	}
	rows, err := s.m.assets.ListTaskScope(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 字段名与前端既有 TaskScopeRow 对齐（一份类型，不造近似的第二份）。
	declared := make([]map[string]any, 0, len(rows))
	for _, ts := range rows {
		var companyID any
		if ts.CompanyID != nil && *ts.CompanyID > 0 {
			companyID = *ts.CompanyID
		}
		declared = append(declared, map[string]any{
			"id": ts.ID, "task_id": ts.TaskID, "kind": ts.Kind,
			"company_id": companyID, "company_name": ts.CompanyName,
			"domain": ts.Domain, "net": ts.Net, "value": ts.Value,
			"source": ts.Source, "reason": ts.Reason,
		})
	}
	writeJSON(w, 200, map[string]any{
		"enforced": enforced, "authorization_basis": basis, "declared": declared,
	})
}

func (s *Server) putScopeGate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var req scopeGateStateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if _, err := s.m.pg.Exec(`UPDATE tasks SET scope_enforced=$2, authorization_basis=$3 WHERE id=$1 AND deleted_at IS NULL`, id, req.Enforced, req.AuthorizationBasis); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 增删范围条目（source='manual'：与 agent/auto 区分，便于审计谁声明的) 。
	reason := req.Reason
	if reason == "" {
		reason = "UI 手动声明"
	}
	var added []map[string]any
	errs := map[string]string{}
	for i, a := range req.Add {
		ts, aerr := s.m.assets.AddAgentScope(id, a.Kind, a.Value, reason, "manual")
		if aerr != nil {
			errs["add["+strconv.Itoa(i)+"]"] = aerr.Error()
			continue
		}
		added = append(added, map[string]any{"kind": ts.Kind, "domain": ts.Domain, "net": ts.Net, "value": ts.Value})
	}
	var removed []int64
	for _, sid := range req.Remove {
		if ok, derr := s.m.assets.DeleteTaskScope(id, sid); derr != nil {
			errs["remove["+strconv.FormatInt(sid, 10)+"]"] = derr.Error()
		} else if ok {
			removed = append(removed, sid)
		}
	}
	if s.m.ScopeGate() != nil {
		s.m.ScopeGate().Invalidate(id)
	}
	s.m.RefreshScopeGate(context.Background(), s.m.List())
	log.Printf("[scope-gate] 任务 #%d 强制=%v（依据: %s，新增 %d，删除 %d）", id, req.Enforced, req.AuthorizationBasis, len(added), len(removed))
	out := map[string]any{"enforced": req.Enforced, "authorization_basis": req.AuthorizationBasis, "added": added, "removed": removed}
	if len(errs) > 0 {
		out["errors"] = errs
	}
	writeJSON(w, 200, out)
}

// taskScopeInvalidated is the agent-side add_task_scope invalidation hook: engine
// wires it into every worker ToolSet (see agentsForTask).
func (s *Server) taskScopeInvalidated(taskID int64) {
	if s.m.ScopeGate() != nil {
		s.m.ScopeGate().Invalidate(taskID)
	}
	s.m.RefreshScopeGate(context.Background(), s.m.List())
}

// registerScopeGate wires the authorization-gate endpoints.
func (s *Server) registerScopeGate(mux *http.ServeMux) {
	base := "/api/tasks/{id}/scope-gate"
	mux.HandleFunc("GET "+base, s.getScopeGate)
	mux.HandleFunc("PUT "+base, s.putScopeGate)
}

var _ = db.TaskScope{} // keep import stable if handlers evolve
