package alert

import (
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// AsyncConfig configures an AsyncSink.
type AsyncConfig struct {
	QueueSize   int           // bounded channel capacity (default 1024)
	DedupWindow time.Duration // collapse identical (category,name,src,dst) within this window (0 = disabled)
	MaxRetries  int           // retry attempts on transient sink error (default 3)
	BaseBackoff time.Duration // initial retry backoff (default 100ms)
}

type dedupEntry struct {
	first      time.Time
	lastEvent  Event
	suppressed int
}

// AsyncSink wraps any Sink with a bounded asynchronous queue, optional
// time-window deduplication, and exponential-backoff retries so slow or
// failing downstream sinks (such as webhooks) never stall live capture.
type AsyncSink struct {
	inner     Sink
	cfg       AsyncConfig
	ch        chan Event
	done      chan struct{}
	closeOnce sync.Once
	closeMu   sync.RWMutex
	closed    atomic.Bool
	dropped   atomic.Int64
	mu        sync.Mutex
	dedup     map[string]*dedupEntry
	stopTick  chan struct{}
	tickDone  chan struct{}
}

// NewAsyncSink starts a background worker wrapping inner. Call Close() to
// flush queued and suppressed events on shutdown.
func NewAsyncSink(inner Sink, cfg AsyncConfig) *AsyncSink {
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 1024
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = 100 * time.Millisecond
	}
	s := &AsyncSink{
		inner: inner,
		cfg:   cfg,
		ch:    make(chan Event, cfg.QueueSize),
		done:  make(chan struct{}),
		dedup: make(map[string]*dedupEntry),
	}
	go s.run()
	if cfg.DedupWindow > 0 {
		interval := cfg.DedupWindow / 2
		if interval < 10*time.Millisecond {
			interval = 10 * time.Millisecond
		}
		if interval > 30*time.Second {
			interval = 30 * time.Second
		}
		s.stopTick = make(chan struct{})
		s.tickDone = make(chan struct{})
		go s.runDedupEviction(interval)
	}
	return s
}

func (s *AsyncSink) runDedupEviction(interval time.Duration) {
	defer close(s.tickDone)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopTick:
			return
		case now := <-ticker.C:
			s.evictExpiredDedup(now)
		}
	}
}

func (s *AsyncSink) evictExpiredDedup(now time.Time) {
	s.closeMu.RLock()
	defer s.closeMu.RUnlock()
	if s.closed.Load() {
		return
	}
	s.mu.Lock()
	var pending []Event
	for k, ent := range s.dedup {
		if now.Sub(ent.first) >= s.cfg.DedupWindow {
			if ent.suppressed > 0 {
				pending = append(pending, withSuppressedCount(ent.lastEvent, ent.suppressed))
			}
			delete(s.dedup, k)
		}
	}
	s.mu.Unlock()
	for _, ev := range pending {
		s.enqueue(ev)
	}
}

func dedupKey(e Event) string {
	return e.Category + "|" + e.Name + "|" + e.Src + "|" + e.Dst
}

// Emit enqueues an event without blocking. If the queue is full or the sink is
// already closed, the event is dropped and counted in Dropped().
func (s *AsyncSink) Emit(e Event) error {
	s.closeMu.RLock()
	defer s.closeMu.RUnlock()
	if s.closed.Load() {
		return fmt.Errorf("alert: async sink is closed")
	}
	if s.cfg.DedupWindow > 0 {
		now := time.Now()
		key := dedupKey(e)
		s.mu.Lock()
		ent, exists := s.dedup[key]
		if exists && now.Sub(ent.first) < s.cfg.DedupWindow {
			ent.suppressed++
			ent.lastEvent = e
			s.mu.Unlock()
			return nil
		}
		// Start a new dedup window; if an old expired entry had suppressed
		// events, flush that summary first.
		var flushEv *Event
		if exists && ent.suppressed > 0 {
			ev := withSuppressedCount(ent.lastEvent, ent.suppressed)
			flushEv = &ev
		}
		s.dedup[key] = &dedupEntry{first: now, lastEvent: e}
		s.mu.Unlock()
		if flushEv != nil {
			s.enqueue(*flushEv)
		}
	}
	s.enqueue(e)
	return nil
}

func withSuppressedCount(e Event, n int) Event {
	cp := e
	cp.Fields = make(map[string]string, len(e.Fields)+1)
	for k, v := range e.Fields {
		cp.Fields[k] = v
	}
	cp.Fields["suppressed_count"] = strconv.Itoa(n)
	return cp
}

func (s *AsyncSink) enqueue(e Event) {
	select {
	case s.ch <- e:
	default:
		s.dropped.Add(1)
	}
}

// Dropped returns the number of events dropped due to a full queue.
func (s *AsyncSink) Dropped() int64 {
	return s.dropped.Load()
}

func (s *AsyncSink) run() {
	defer close(s.done)
	for ev := range s.ch {
		s.deliverWithRetry(ev)
	}
}

func (s *AsyncSink) deliverWithRetry(e Event) {
	attempts := 1 + s.cfg.MaxRetries
	backoff := s.cfg.BaseBackoff
	for i := 0; i < attempts; i++ {
		if err := s.inner.Emit(e); err == nil {
			return
		}
		if i+1 < attempts {
			time.Sleep(backoff)
			backoff *= 2
		}
	}
}

// Close flushes any suppressed deduplication summaries, drains the queue, and
// waits for the background worker to finish.
func (s *AsyncSink) Close() {
	s.closeOnce.Do(func() {
		if s.stopTick != nil {
			close(s.stopTick)
		}
		s.closeMu.Lock()
		s.closed.Store(true)
		if s.cfg.DedupWindow > 0 {
			s.mu.Lock()
			var pending []Event
			for k, ent := range s.dedup {
				if ent.suppressed > 0 {
					pending = append(pending, withSuppressedCount(ent.lastEvent, ent.suppressed))
				}
				delete(s.dedup, k)
			}
			s.mu.Unlock()
			for _, ev := range pending {
				s.enqueue(ev)
			}
		}
		close(s.ch)
		s.closeMu.Unlock()
		if s.tickDone != nil {
			<-s.tickDone
		}
		<-s.done
	})
}
