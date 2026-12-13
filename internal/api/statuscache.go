package api

import (
	"sync"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

// Public status pages are unauthenticated: without a cache every view would
// recompute the 24-hour uptime (up to a day of raw rows) and the 90-day timeline of
// every monitor on the page. statusFiguresCache keeps those two figures per
// monitor for a short time, so a popular or hammered page costs two small
// indexed lookups per view (the page and its monitor list, never cached)
// plus, at most once per monitor per statusFiguresTTL, the figures.
//
// Only the figures are cached, keyed by monitor and page owner: they are the
// same for every visitor, and they are computed and served only after the
// password check, which always uses the page as just read from the database.
// The page itself (name, description, password, monitor list and order) and
// each monitor's name and current status are read on every view, so edits
// show at once; a history reset drops the monitor's entries (forget);
// otherwise new check results show within statusFiguresTTL, and an entry
// computed on an earlier UTC day is not used.
const (
	statusFiguresTTL = 30 * time.Second
	// About 4.5 KB per entry (90 days), so under 5 MB when full.
	maxStatusFiguresEntries = 1024
)

type statusFigures struct {
	uptime24h float64
	daily     []model.DailyUptime // shared between views: read only
}

type statusFiguresKey struct{ monitorID, ownerID int64 }

type statusFiguresEntry struct {
	figures statusFigures
	expires time.Time
	day     string // UTC day the computation started on
}

type statusFiguresCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	max     int
	now     func() time.Time
	entries map[statusFiguresKey]statusFiguresEntry
	// gen counts forget calls: figures computed while one ran (they may
	// predate a reset) are not stored.
	gen uint64
}

func newStatusFiguresCache(ttl time.Duration, max int, now func() time.Time) *statusFiguresCache {
	return &statusFiguresCache{ttl: ttl, max: max, now: now, entries: map[statusFiguresKey]statusFiguresEntry{}}
}

// statusFiguresTicket records, at a miss, what put needs to know about the
// moment the computation started.
type statusFiguresTicket struct {
	gen uint64 // forget calls so far
	day string // UTC day: the timeline computed from now ends on it
}

// get returns the cached figures if they are fresh and, on a miss, a ticket
// to pass to put with the figures the caller computes. A nil cache never
// hits.
func (c *statusFiguresCache) get(k statusFiguresKey) (statusFigures, statusFiguresTicket, bool) {
	if c == nil {
		return statusFigures{}, statusFiguresTicket{}, false
	}
	now := c.now()
	day := now.UTC().Format("2006-01-02")
	c.mu.Lock()
	defer c.mu.Unlock()
	ticket := statusFiguresTicket{gen: c.gen, day: day}
	e, ok := c.entries[k]
	if !ok {
		return statusFigures{}, ticket, false
	}
	if !now.Before(e.expires) || e.day != day {
		delete(c.entries, k)
		return statusFigures{}, ticket, false
	}
	return e.figures, ticket, true
}

// put stores figures computed after get returned ticket, unless forget ran
// meanwhile. The entry is stamped with the day the computation started (a
// timeline computed just before UTC midnight ends on that day, and must not
// be served after it). When the cache is full, expired entries go first,
// then the one closest to expiry.
func (c *statusFiguresCache) put(k statusFiguresKey, f statusFigures, ticket statusFiguresTicket) {
	if c == nil || c.max < 1 {
		return
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if ticket.gen != c.gen {
		return
	}
	if _, ok := c.entries[k]; !ok && len(c.entries) >= c.max {
		for key, e := range c.entries {
			if !now.Before(e.expires) {
				delete(c.entries, key)
			}
		}
		for len(c.entries) >= c.max {
			var oldest statusFiguresKey
			var oldestExp time.Time
			first := true
			for key, e := range c.entries {
				if first || e.expires.Before(oldestExp) {
					oldest, oldestExp, first = key, e.expires, false
				}
			}
			delete(c.entries, oldest)
		}
	}
	c.entries[k] = statusFiguresEntry{figures: f, expires: now.Add(c.ttl), day: ticket.day}
}

// forget drops the entries of a monitor (e.g. after a history reset).
func (c *statusFiguresCache) forget(monitorID int64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	for k := range c.entries {
		if k.monitorID == monitorID {
			delete(c.entries, k)
		}
	}
}

func (c *statusFiguresCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
