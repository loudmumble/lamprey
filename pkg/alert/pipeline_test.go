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

func TestAsyncSinkConcurrentEmitAndClose(t *testing.T) {
	rec := &recordingSink{}
	as := NewAsyncSink(rec, AsyncConfig{
		QueueSize:   128,
		DedupWindow: 20 * time.Millisecond,
		MaxRetries:  0,
	})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ev := sampleEvent()
			for i := 0; i < 100; i++ {
				_ = as.Emit(ev)
			}
		}(g)
	}
	time.Sleep(5 * time.Millisecond)
	as.Close()
	wg.Wait()
	// Emit after Close must return an error and never panic.
	if err := as.Emit(sampleEvent()); err == nil {
		t.Error("expected error emitting after Close")
	}
}

func TestAsyncSinkDedupPeriodicEviction(t *testing.T) {
	rec := &recordingSink{}
	as := NewAsyncSink(rec, AsyncConfig{
		QueueSize:   64,
		DedupWindow: 30 * time.Millisecond,
		MaxRetries:  0,
	})
	defer as.Close()

	ev := sampleEvent()
	_ = as.Emit(ev)
	_ = as.Emit(ev)
	_ = as.Emit(ev)

	// Wait for periodic eviction ticker to flush the expired dedup entry without calling Close.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		rec.mu.Lock()
		n := len(rec.events)
		rec.mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.events) != 2 {
		t.Fatalf("expected 2 events after periodic dedup eviction, got %d", len(rec.events))
	}
	if rec.events[1].Fields["suppressed_count"] != "2" {
		t.Errorf("expected suppressed_count=2, got %q", rec.events[1].Fields["suppressed_count"])
	}
}

func TestWebhookSinkBlockLoopbackToggle(t *testing.T) {
	sink := NewWebhookSink("http://127.0.0.1:1/hook")
	sink.BlockLoopback = true
	err := sink.Emit(sampleEvent())
	if err == nil {
		t.Fatal("expected loopback webhook to be blocked when BlockLoopback=true")
	}
}
