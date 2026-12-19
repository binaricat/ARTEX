package server

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestScopeGateAPIAddRemove 端到端验证授权门的读写端点（真库）：
// PUT 能开强制 + 写依据 + 手动添加范围条目（source=manual），GET 读回一致，
// 再 PUT remove 能删掉。这是 UI「授权范围」tab 依赖的接口契约。
func TestScopeGateAPIAddRemove(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer pg.Close()

	pt, err := pg.CreateTaskWithOptions("scope-gate-api-test", "api test", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(pt.ID) })

	// 最小 Manager：容器层处理器只需要 pg / assets / scopeGate / tasks。
	m := &Manager{dir: t.TempDir(), pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}}
	m.scopeGate = db.NewScopeGate(pg)
	s := &Server{m: m}
	taskID := strconv.FormatInt(pt.ID, 10)

	// ---- PUT：开强制 + 依据 + 添加 root_domain ----
	body := `{"enforced":true,"authorization_basis":"TO-2026-042","add":[{"kind":"root_domain","value":"api.scope-test.example"}],"reason":"单测声明"}`
	req := httptest.NewRequest("PUT", "/api/tasks/"+taskID+"/scope-gate", strings.NewReader(body))
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.putScopeGate(rec, req)
	if rec.Code != 200 {
		t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	var putRes struct {
		Enforced bool              `json:"enforced"`
		Basis    string            `json:"authorization_basis"`
		Added    []map[string]any  `json:"added"`
		Errors   map[string]string `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &putRes); err != nil {
		t.Fatalf("decode PUT: %v (%s)", err, rec.Body.String())
	}
	if len(putRes.Errors) > 0 {
		t.Fatalf("PUT reported errors: %v", putRes.Errors)
	}
	if !putRes.Enforced || putRes.Basis != "TO-2026-042" {
		t.Fatalf("PUT echo wrong: %+v", putRes)
	}
	if len(putRes.Added) != 1 {
		t.Fatalf("expected 1 added entry, got %d", len(putRes.Added))
	}

	// ---- GET：读回一致 ----
	req = httptest.NewRequest("GET", "/api/tasks/"+taskID+"/scope-gate", nil)
	req.SetPathValue("id", taskID)
	rec = httptest.NewRecorder()
	s.getScopeGate(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET status=%d body=%s", rec.Code, rec.Body.String())
	}
	type declaredRow struct {
		ID     int64  `json:"id"`
		Kind   string `json:"kind"`
		Domain string `json:"domain"`
		Source string `json:"source"`
	}
	var getRes struct {
		Enforced bool          `json:"enforced"`
		Basis    string        `json:"authorization_basis"`
		Declared []declaredRow `json:"declared"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &getRes); err != nil {
		t.Fatalf("decode GET: %v (%s)", err, rec.Body.String())
	}
	if !getRes.Enforced || getRes.Basis != "TO-2026-042" {
		t.Fatalf("GET read back wrong: %+v", getRes)
	}
	// root_domain 会归一化到可注册根域：声明 api.scope-test.example → 存 scope-test.example
	// （这正是 root_domain 的语义：一条声明覆盖该根域下的全部子域）。
	var found *declaredRow
	for i := range getRes.Declared {
		if getRes.Declared[i].Domain == "scope-test.example" {
			found = &getRes.Declared[i]
		}
	}
	if found == nil {
		t.Fatalf("declared domain missing: %s", rec.Body.String())
	}
	if found.Kind != "root_domain" || found.Source != "manual" {
		t.Fatalf("declared entry wrong: %+v", found)
	}

	// ---- PUT：删除该条目 ----
	body = `{"enforced":true,"authorization_basis":"TO-2026-042","remove":[` + strconv.FormatInt(found.ID, 10) + `]}`
	req = httptest.NewRequest("PUT", "/api/tasks/"+taskID+"/scope-gate", strings.NewReader(body))
	req.SetPathValue("id", taskID)
	rec = httptest.NewRecorder()
	s.putScopeGate(rec, req)
	if rec.Code != 200 {
		t.Fatalf("PUT(remove) status=%d body=%s", rec.Code, rec.Body.String())
	}
	var delRes struct {
		Removed []int64 `json:"removed"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &delRes)
	if len(delRes.Removed) != 1 {
		t.Fatalf("expected 1 removed, got %v (%s)", delRes.Removed, rec.Body.String())
	}

	// 删掉后 GET 里不应再有该域
	req = httptest.NewRequest("GET", "/api/tasks/"+taskID+"/scope-gate", nil)
	req.SetPathValue("id", taskID)
	rec = httptest.NewRecorder()
	s.getScopeGate(rec, req)
	if strings.Contains(rec.Body.String(), "scope-test.example") {
		t.Fatalf("removed domain still present: %s", rec.Body.String())
	}
}
