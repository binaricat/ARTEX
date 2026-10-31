package llm

import (
	"bufio"
	"bytes"
	"context"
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

// idleWatchdog cancels its context when reset() is not called within d — i.e.
// when no SSE frame arrived for d. The underlying HTTP read unblocks via the
// cancelled request context.
type idleWatchdog struct {
	cancel context.CancelFunc
	timer  *time.Timer
	d      time.Duration
}

func startIdleWatchdog(parent context.Context, d time.Duration) (context.Context, *idleWatchdog) {
	ctx, cancel := context.WithCancel(parent)
	w := &idleWatchdog{cancel: cancel, d: d}
	w.timer = time.AfterFunc(d, cancel)
	return ctx, w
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