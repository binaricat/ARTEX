package db

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestNoDestructiveTestCleanup is a repository guard, not a DB test.
//
// Background (2026-11-03): a server test reached its "nothing configured" state by
// listing llm_profiles and deleting every row it found. These tests run against
// whatever database DSN() points at — for this checkout, the live dev database —
// so `go test ./server` deleted a real installation's 8 LLM profiles. That test
// is now pure; this guard keeps the pattern from coming back.
//
// The flagged shape is narrow on purpose: a List*() result that is then ranged
// over with a delete inside the loop body. That is "delete rows I did not create".
// Scoped cleanup (`DELETE FROM t WHERE id=$1`, deleting one own fixture) passes.
func TestNoDestructiveTestCleanup(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Skipf("cannot resolve repo root: %v", err)
	}
	listAssign := regexp.MustCompile(`(?m)^\s*(\w+)\s*(?:,\s*\w+\s*)?:?=\s*[^\n]*\.?List[A-Za-z]+\s*\(`)
	unboundedDelete := regexp.MustCompile("`DELETE\\s+FROM\\s+[a-z_]+`")

	var offenders []string
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", ".next", "third_party", "tools", "pgdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if filepath.Base(path) == "destructive_cleanup_guard_test.go" {
			return nil
		}
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		src := string(b)
		rel, _ := filepath.Rel(root, path)

		listed := map[string]bool{}
		for _, m := range listAssign.FindAllStringSubmatch(src, -1) {
			listed[m[1]] = true
		}
		if len(listed) > 0 {
			lines := strings.Split(src, "\n")
			for i, line := range lines {
				trimmed := strings.TrimSpace(line)
				for v := range listed {
					if !strings.HasPrefix(trimmed, "for ") || !strings.Contains(trimmed, "range "+v) {
						continue
					}
					indent := len(line) - len(strings.TrimLeft(line, " \t"))
					for j := i + 1; j < len(lines) && j < i+25; j++ {
						body := lines[j]
						if strings.TrimSpace(body) == "}" && len(body)-len(strings.TrimLeft(body, " \t")) <= indent {
							break
						}
						if strings.Contains(body, "Delete") || strings.Contains(body, "DELETE FROM") {
							offenders = append(offenders, rel+":"+itoaTest(i+1)+" (ranges over List*() result and deletes inside the loop)")
							break
						}
					}
				}
			}
		}
		if unboundedDelete.MatchString(src) {
			offenders = append(offenders, rel+" (DELETE FROM without WHERE)")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if len(offenders) > 0 {
		t.Fatalf("tests must not delete rows they did not create — these run against the live dev database:\n  %s", strings.Join(offenders, "\n  "))
	}
}

func itoaTest(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
