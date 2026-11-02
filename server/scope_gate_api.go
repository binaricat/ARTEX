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
	declared := make([]map[string]any, 0, len(rows))
	for _, ts := range rows {
		declared = append(declared, map[string]any{
			"id": ts.ID, "kind": ts.Kind, "domain": ts.Domain, "net": ts.Net,
			"value": ts.Value, "company": ts.CompanyName, "source": ts.Source, "reason": ts.Reason,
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
	if s.m.ScopeGate() != nil {
		s.m.ScopeGate().Invalidate(id)
	}
	s.m.RefreshScopeGate(context.Background(), s.m.List())
	log.Printf("[scope-gate] 任务 #%d 强制=%v（依据: %s）", id, req.Enforced, req.AuthorizationBasis)
	writeJSON(w, 200, map[string]any{"enforced": req.Enforced, "authorization_basis": req.AuthorizationBasis})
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
