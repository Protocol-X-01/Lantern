package sentinel

import (
	"context"
	"sync"
)

const auditQueueCapacity = 256

type auditQueue struct {
	mu     sync.Mutex
	closed bool
	events chan event
	done   chan struct{}
}

func (s *Sentinel) emit(e event) {
	if s.audit == nil {
		// Unit tests that assert exact event contents can write inline.
		s.writeAudit(e)
		return
	}
	q := s.audit
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		select {
		case q.events <- e:
			return
		default:
		}
	}
	s.recordDrop()
	if q.closed {
		s.flushCaseDefects()
	}
}

// ShutdownAudit closes the queue and waits for its worker up to ctx's deadline.
// A blocked writer may outlive the deadline, so callers must be able to exit.
func (s *Sentinel) ShutdownAudit(ctx context.Context) error {
	if s.audit == nil {
		return nil
	}
	q := s.audit
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.events)
	}
	q.mu.Unlock()
	select {
	case <-q.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
