package scrub

import "container/list"

type lruEntry[K comparable, V any] struct {
	key K
	val V
}

// lruCache is a non-thread-safe O(1) bounded LRU cache (callers hold Scrubber.mu).
type lruCache[K comparable, V any] struct {
	cap   int
	ll    *list.List
	items map[K]*list.Element
}

func newLRUCache[K comparable, V any](cap int) *lruCache[K, V] {
	if cap < 0 {
		cap = 0
	}
	return &lruCache[K, V]{
		cap:   cap,
		ll:    list.New(),
		items: make(map[K]*list.Element, cap),
	}
}

func (c *lruCache[K, V]) Get(key K) (V, bool) {
	if c == nil || c.cap == 0 {
		var zero V
		return zero, false
	}
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*lruEntry[K, V]).val, true
	}
	var zero V
	return zero, false
}

func (c *lruCache[K, V]) Put(key K, val V) {
	if c == nil || c.cap == 0 {
		return
	}
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		el.Value.(*lruEntry[K, V]).val = val
		return
	}
	if c.ll.Len() >= c.cap {
		if tail := c.ll.Back(); tail != nil {
			c.ll.Remove(tail)
			delete(c.items, tail.Value.(*lruEntry[K, V]).key)
		}
	}
	el := c.ll.PushFront(&lruEntry[K, V]{key: key, val: val})
	c.items[key] = el
}

func (c *lruCache[K, V]) Len() int {
	if c == nil {
		return 0
	}
	return c.ll.Len()
}
