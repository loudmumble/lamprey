package alert

import (
	"errors"
	"sync"
	"testing"
	"time"
)

type recordingSink struct {
	mu       sync.Mutex
	events   []Event
	failFor  int
	attempts int
}

func (r *recordingSink) Emit(e Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.attempts++
	if r.attempts <= r.failFor {
		return errors.New("transient error")
	}
	r.events = append(r.events, e)
	return nil
}

func TestAsyncSinkDedupAndFlush(t *testing.T) {
	rec := &recordingSink{}
	as := NewAsyncSink(rec, AsyncConfig{
		QueueSize:   64,
		DedupWindow: 5 * time.Second,
		MaxRetries:  1,
		BaseBackoff: time.Millisecond,
	})
	ev := sampleEvent()
	for i := 0; i < 5; i++ {
		if err := as.Emit(ev); err != nil {
			t.Fatal(err)
		}
	}
	as.Close()

	rec.mu.Lock()
	defer rec.mu.Unlock()
	// First event emitted immediately + 1 summary on Close with suppressed_count=4
	if len(rec.events) != 2 {
		t.Fatalf("expected 2 events (initial + dedup summary), got %d: %+v", len(rec.events), rec.events)
	}
	if rec.events[1].Fields["suppressed_count"] != "4" {
		t.Errorf("expected suppressed_count=4, got %q", rec.events[1].Fields["suppressed_count"])
	}
}

func TestAsyncSinkRetrySucceeds(t *testing.T) {
	rec := &recordingSink{failFor: 2}
	as := NewAsyncSink(rec, AsyncConfig{
		QueueSize:   16,
		MaxRetries:  3,
		BaseBackoff: time.Millisecond,
	})
	_ = as.Emit(sampleEvent())
	as.Close()

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.events) != 1 || rec.attempts != 3 {
		t.Errorf("expected 1 delivered event after 3 attempts, got events=%d attempts=%d", len(rec.events), rec.attempts)
	}
}
