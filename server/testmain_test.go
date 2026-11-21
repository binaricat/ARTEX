package server

import (
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// sweepLeakedEgressProfiles removes fixture LLM profiles left in the *_test
// database by an earlier run whose t.Cleanup never executed. Rows that would
// egress (empty or non-loopback base_url) are deleted before the suite starts,
// so the engine can never resolve them into live vendor calls. 2026-11-21: a
// leaked chat-reason-fixture (anthropic, empty base_url) became the *_test
// default and planner/worker hammered api.anthropic.com with 403s for minutes.
// Loopback stubs are kept — they are the sanctioned way to exercise the engine.
func sweepLeakedEgressProfiles() {
	dsn, _, err := db.DSN()
	if err != nil {
		return
	}
	if u, perr := url.Parse(dsn); perr != nil || u.Hostname() != "127.0.0.1" || !strings.HasSuffix(u.Path, "_test") {
		return
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		return
	}
	defer conn.Close()
	rows, err := conn.Query(`SELECT id, name, COALESCE(base_url,'') FROM llm_profiles`)
	if err != nil {
		return
	}
	var stale []int64
	for rows.Next() {
		var id int64
		var name, baseURL string
		if rows.Scan(&id, &name, &baseURL) != nil {
			continue
		}
		host := ""
		raw := strings.TrimSpace(baseURL)
		if raw != "" {
			if !strings.Contains(raw, "://") {
				raw = "http://" + raw
			}
			if u, perr := url.Parse(raw); perr == nil {
				host = u.Hostname()
			}
		}
		loopback := false
		switch host {
		case "localhost", "::1":
			loopback = true
		default:
			if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
				loopback = true
			}
		}
		if !loopback {
			stale = append(stale, id)
			fmt.Printf("[sweep] dropping leaked egress profile %d (%s, base_url=%q)\n", id, name, baseURL)
		}
	}
	rows.Close()
	for _, id := range stale {
		if _, err := conn.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id); err != nil {
			fmt.Printf("[sweep] delete profile %d failed: %v\n", id, err)
		}
	}
}

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite so cross-package DELETE cleanup races with db/agent
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	sweepLeakedEgressProfiles()
	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}
