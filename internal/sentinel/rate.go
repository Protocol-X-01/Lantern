package sentinel

import (
	"container/list"
	"time"
)

const maxRateClients = 8192
const maxRatePrunePerRequest = 32

type bucket struct {
	client string
	end    time.Time
	count  int
}

// Every bucket shares the configured window and new windows use a monotonic
// clock. Adding or resetting a bucket therefore puts its expiry at the tail.
// Access to the table is serialized by Sentinel's rate mutex.
type rateTable struct {
	clients map[string]*list.Element
	expiry  list.List
}

func (t *rateTable) observe(client string, now time.Time, window time.Duration, limit int) (exceeded, tracked bool, pruned uint64) {
	entry := t.clients[client]
	if entry == nil {
		if len(t.clients) >= maxRateClients {
			pruned = t.reclaim(now)
			if len(t.clients) >= maxRateClients {
				// Table is full and no entries could be reclaimed. Evict the
				// oldest tracked client (front of the expiry list) to make room
				// for the new one, keeping the table bounded without letting a
				// new client bypass rate scoring entirely.
				if entry := t.expiry.Front(); entry != nil {
					b := entry.Value.(*bucket)
					delete(t.clients, b.client)
					t.expiry.Remove(entry)
				}
				entry = t.expiry.PushBack(&bucket{client: client, end: now.Add(window)})
				t.clients[client] = entry
			} else {
				entry = t.expiry.PushBack(&bucket{client: client, end: now.Add(window)})
				t.clients[client] = entry
			}
		} else {
			entry = t.expiry.PushBack(&bucket{client: client, end: now.Add(window)})
			t.clients[client] = entry
		}
	}
	b := entry.Value.(*bucket)
	if !now.Before(b.end) {
		b.end = now.Add(window)
		b.count = 0
		t.expiry.MoveToBack(entry)
	}
	if b.count <= limit {
		b.count++
	}
	return b.count > limit, true, pruned
}

func (t *rateTable) reclaim(now time.Time) uint64 {
	var pruned uint64
	for pruned < maxRatePrunePerRequest {
		entry := t.expiry.Front()
		if entry == nil {
			break
		}
		b := entry.Value.(*bucket)
		if now.Before(b.end) {
			break
		}
		delete(t.clients, b.client)
		t.expiry.Remove(entry)
		pruned++
	}
	return pruned
}
