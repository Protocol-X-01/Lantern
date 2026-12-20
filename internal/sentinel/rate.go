package sentinel

import (
	"container/list"
	"time"
)

const maxRateClients = 8192
const maxRatePrunePerRequest = 32
const maxBanListClients = 4096

type bucket struct {
	client string
	end    time.Time
	count  int
}

// rateTable is a bounded, LRU-style rate identity table. When the table is
// full, expired entries are reclaimed first; if still full, the oldest tracked
// client is evicted and moved to the ban list so it cannot restart at count 0.
// The bound holds for returning ban-list peers too: a restore makes room the
// same way a new identity does, so returns cannot grow the table past capacity.
type rateTable struct {
	clients  map[string]*list.Element
	expiry   list.List
	banList  map[string]*list.Element // evicted client -> expiry-list element holding last count
	banOrder list.List                // FIFO order for bounding the ban list
}

func (t *rateTable) observe(client string, now time.Time, window time.Duration, limit int) (exceeded, tracked bool, pruned uint64) {
	entry := t.clients[client]
	if entry == nil {
		// A previously evicted client returns: restore its last count so it
		// doesn't get a fresh start at 0 and bypass rate scoring.
		if banEntry, ok := t.banList[client]; ok {
			b := banEntry.Value.(*bucket)
			// Restore the saved count, but don't let it sit exactly at the
			// limit where the next request would immediately cross it — bump
			// by one so the returning peer is already rate-scored on arrival.
			b.count = min(b.count+1, limit+1)
			b.end = now.Add(window)
			delete(t.banList, client)
			t.banOrder.Remove(banEntry)
			pruned = t.makeRoom(now)
			entry = t.expiry.PushBack(b)
			t.clients[client] = entry
		} else {
			if len(t.clients) >= maxRateClients {
				pruned = t.makeRoom(now)
			}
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

// addToBanList records an evicted client's last count so it can be restored
// if it returns. The ban list is bounded; when full, the lowest-count entry
// (oldest on ties) is dropped so a low-count peer flood cannot flush repeat
// offenders.
func (t *rateTable) addToBanList(client string, count int) {
	if t.banList == nil {
		t.banList = make(map[string]*list.Element)
	}
	if existing, exists := t.banList[client]; exists {
		b := existing.Value.(*bucket)
		if count > b.count {
			b.count = count
		}
		return
	}
	if len(t.banList) >= maxBanListClients {
		var victim *list.Element
		for e := t.banOrder.Front(); e != nil; e = e.Next() {
			if victim == nil || e.Value.(*bucket).count < victim.Value.(*bucket).count {
				victim = e
			}
		}
		if victim != nil {
			old := victim.Value.(*bucket)
			delete(t.banList, old.client)
			t.banOrder.Remove(victim)
		}
	}
	entry := t.banOrder.PushBack(&bucket{client: client, end: time.Time{}, count: count})
	t.banList[client] = entry
}

// makeRoom reclaims expired entries and, if the table is still full, evicts
// the oldest tracked client (front of the expiry list) to the ban list so it
// cannot restart at count 0. Returns the number of expired entries pruned.
func (t *rateTable) makeRoom(now time.Time) uint64 {
	pruned := t.reclaim(now)
	if len(t.clients) >= maxRateClients {
		if entry := t.expiry.Front(); entry != nil {
			b := entry.Value.(*bucket)
			delete(t.clients, b.client)
			t.expiry.Remove(entry)
			t.addToBanList(b.client, b.count)
		}
	}
	return pruned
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
