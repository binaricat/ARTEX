package db

import (
	"context"
	"testing"
)

// TestFindDuplicateFinding 用真库验证去重判定：同一探索里同 vulnclass+name 判重并
// 回出节点 id；不同 name（或大小写不同的同名）行为正确。
//
// 回归点：这个查询按 exploration_id 过滤。早期实现误传 task id —— 两者在本库不相等
// （实测 111→127、37→40），会让去重静默失效。测试同时断言「用 task id 查不到」，
// 把这层区分钉死。
func TestFindDuplicateFinding(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	pt, err := d.CreateTaskWithOptions("dedupe-test", "test", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(pt.ID) })

	exp := d.Exploration(pt.ExplorationID)
	ctx := context.Background()
	if _, err := exp.RecordFinding(ctx, RecordFindingInput{
		TaskID: pt.ID, VulnClass: "SQLi", Name: "布尔盲注 @ /api/user?id=",
		Severity: "high", Summary: "dedupe fixture", Evidence: "n/a",
	}); err != nil {
		t.Fatalf("record finding: %v", err)
	}

	dup, nodeID, err := exp.FindDuplicateFinding(pt.ExplorationID, "sqli", "布尔盲注 @ /api/user?id=")
	if err != nil {
		t.Fatal(err)
	}
	if !dup || nodeID == "" {
		t.Fatalf("same vulnclass+name must be a duplicate (got dup=%v id=%q)", dup, nodeID)
	}

	if dup, _, err := exp.FindDuplicateFinding(pt.ExplorationID, "SQLi", "完全不同的名称"); err != nil || dup {
		t.Fatalf("different name must not be a duplicate (dup=%v err=%v)", dup, err)
	}
	if dup, _, err := exp.FindDuplicateFinding(pt.ExplorationID, "XSS", "布尔盲注 @ /api/user?id="); err != nil || dup {
		t.Fatalf("different vulnclass must not be a duplicate (dup=%v err=%v)", dup, err)
	}

	// 传 task id 而非探索 id：本 fixture 里两者不同，应当查不到（钉住参数语义）。
	if pt.ID != pt.ExplorationID {
		if dup, _, err := exp.FindDuplicateFinding(pt.ID, "SQLi", "布尔盲注 @ /api/user?id="); err != nil || dup {
			t.Fatalf("task id must not be used as exploration id (dup=%v err=%v)", dup, err)
		}
	}
}
