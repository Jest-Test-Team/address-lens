package lookup

import (
	"container/list"
	"sync"
	"time"
)

// cache is a bounded LRU of provider answers with a per-entry expiry. It saves the providers'
// free quotas: Chainabuse allows only a handful of calls a month on a standard key.
type cache struct {
	mu    sync.Mutex
	max   int
	ll    *list.List
	items map[string]*list.Element
	now   func() time.Time
}

type entry struct {
	key     string
	result  Result
	expires time.Time
}

func newCache(max int, now func() time.Time) *cache {
	return &cache{max: max, ll: list.New(), items: map[string]*list.Element{}, now: now}
}

func (c *cache) get(key string) (Result, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return Result{}, false
	}
	e := el.Value.(*entry)
	if !c.now().Before(e.expires) {
		c.ll.Remove(el)
		delete(c.items, key)
		return Result{}, false
	}
	c.ll.MoveToFront(el)
	return e.result, true
}

func (c *cache) put(key string, r Result, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		el.Value = &entry{key: key, result: r, expires: c.now().Add(ttl)}
		c.ll.MoveToFront(el)
		return
	}
	c.items[key] = c.ll.PushFront(&entry{key: key, result: r, expires: c.now().Add(ttl)})
	for c.ll.Len() > c.max {
		oldest := c.ll.Back()
		c.ll.Remove(oldest)
		delete(c.items, oldest.Value.(*entry).key)
	}
}
