package server

import (
	"context"
	"testing"
	"time"
)

// newTestServer starts a Server whose background workers are guaranteed to stop
// before the caller closes the Manager.
//
// Why this exists: New starts task runtimes (planner + worker loops), the
// task-archive worker, the retention worker and the side-question snapshot
// publisher. They all derive from the context passed to New and only return on
// cancellation. A test that passes context.Background() therefore leaves them
// running forever; the usual `defer m.Close()` then closes the database while
// those loops are still retrying writes, which shows up as "sql: database is
// closed" spam and as t.TempDir cleanup failing with "directory not empty".
//
// The returned stop function cancels the context and waits for the workers. Call
// it with defer AFTER `defer m.Close()` has been registered: defers run LIFO, so
// stop() runs first and the database closes only once the workers are done.
//
//	s, stop := newTestServer(t, m, td, td, td)
//	defer stop()
func newTestServer(t *testing.T, m *Manager, skillDir, dataDir, keyDir string) (*Server, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, skillDir, dataDir, keyDir)
	var once bool
	return s, func() {
		if once {
			return
		}
		once = true
		cancel()
		// Bounded wait: a wedged worker must not hang the test binary.
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancelShutdown()
		s.Shutdown(shutdownCtx)
	}
}
