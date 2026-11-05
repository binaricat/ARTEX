package llm

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// sseScanner reads Server-Sent Events from a response body, yielding the
// (event, data) pair of each message. Anthropic uses named events; OpenAI uses
// bare data lines. Both are handled.
type sseScanner struct {
	r *bufio.Reader
}

func newSSEScanner(body io.Reader) *sseScanner {
	return &sseScanner{r: bufio.NewReaderSize(body, 64*1024)}
}

// next returns the next event's (type, data). event is "" for bare-data streams.
// Returns io.EOF at end of stream.
func (s *sseScanner) next() (event, data string, err error) {
	var buf bytes.Buffer
	for {
		line, rerr := s.r.ReadString('\n')
		if rerr != nil {
			if rerr == io.EOF && (buf.Len() > 0 || event != "") {
				return event, strings.TrimRight(buf.String(), "\n"), nil
			}
			return "", "", rerr
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if buf.Len() > 0 || event != "" {
				return event, strings.TrimRight(buf.String(), "\n"), nil
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(line[len("event:"):])
		case strings.HasPrefix(line, "data:"):
			d := line[len("data:"):]
			d = strings.TrimPrefix(d, " ")
			buf.WriteString(d)
			buf.WriteByte('\n')
		default:
			// comment / unknown field — ignore
		}
	}
}

// DefaultSSEIdleTimeout is the max silence between SSE frames before the stream
// is declared stalled and cancelled. A gateway that wedges mid-stream (TCP alive,
// zero bytes) otherwise holds an agent turn open for tens of minutes with no
// feedback; cancelling surfaces a retryable error the retry ladder can act on.
// Package var so tests can shorten it.
var DefaultSSEIdleTimeout = 5 * time.Minute

// ErrStreamStalled marks a request cancelled because the upstream went silent (idle
// watchdog) rather than because the caller cancelled the turn. The distinction is
// load-bearing: a stalled upstream must fail over to the next profile, while a
// caller cancel/task deadline must NOT (retrying the user's intent would be wrong).
var ErrStreamStalled = errors.New("llm: upstream stalled (no SSE frame)")

// idleWatchdog cancels its context when reset() is not called within d — i.e.
// when no SSE frame arrived for d. The underlying HTTP read unblocks via the
// cancelled request context.
type idleWatchdog struct {
	cancel context.CancelFunc // plain cancel: normal teardown must NOT read as a stall
	timer  *time.Timer
	d      time.Duration
}

func startIdleWatchdog(parent context.Context, d time.Duration) (context.Context, *idleWatchdog) {
	ctx, cancel := context.WithCancelCause(parent)
	w := &idleWatchdog{cancel: func() { cancel(context.Canceled) }, d: d}
	// Only the timer labels the cancellation as a stall, so a normal completion
	// (stop) can never be mistaken for one downstream.
	w.timer = time.AfterFunc(d, func() { cancel(ErrStreamStalled) })
	return ctx, w
}

// stalledErr labels a mid-stream read error as ErrStreamStalled when the idle
// watchdog (not the caller) fired. The pool then fails this profile over instead
// of treating the silence as a user cancellation.
func stalledErr(w *idleWatchdog, ctx context.Context, err error) error {
	if w.stalled(ctx) {
		return fmt.Errorf("%w: %v", ErrStreamStalled, err)
	}
	return err
}

// stalled reports whether this watchdog's context was cancelled by the timer
// rather than by the parent — i.e. the upstream stalled. Callers use it to build
// an ErrStreamStalled-carrying error so the failover chain retries elsewhere.
func (w *idleWatchdog) stalled(ctx context.Context) bool {
	return w != nil && errors.Is(context.Cause(ctx), ErrStreamStalled)
}

// reset re-arms the timer after a frame was consumed.
func (w *idleWatchdog) reset() {
	if w != nil && w.timer != nil {
		w.timer.Reset(w.d)
	}
}

// stop disarms and releases the watchdog (never cancels on normal EOF).
func (w *idleWatchdog) stop() {
	if w != nil {
		w.timer.Stop()
		w.cancel()
	}
}