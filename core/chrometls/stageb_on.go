//go:build cuvenstageb

package chrometls

import "github.com/yujielab/cuven-vpn/core/third_party/cuventls"

// StageBBuilt reports whether this build contains stage B (the cuvenstageb
// tag).
const StageBBuilt = true

// stageBLRU is a cuventls LRU session cache.
type stageBLRU struct{ cuventls.ClientSessionCache }

func (stageBLRU) isStageBCache() {}

// NewStageBCache returns a cuventls LRU session cache of size sessions.
func NewStageBCache(size int) StageBCache {
	return stageBLRU{cuventls.NewLRUClientSessionCache(size)}
}

// scopedStageBCache is scopedCache for cuventls sessions.
type scopedStageBCache struct {
	inner cuventls.ClientSessionCache
	scope string
}

func (scopedStageBCache) isStageBCache() {}

func (c scopedStageBCache) Get(key string) (*cuventls.ClientSessionState, bool) {
	return c.inner.Get(c.scope + key)
}
func (c scopedStageBCache) Put(key string, s *cuventls.ClientSessionState) {
	c.inner.Put(c.scope+key, s)
}

func scopeStageBCache(c StageBCache, scope string) StageBCache {
	inner, ok := c.(cuventls.ClientSessionCache)
	if !ok {
		return nil
	}
	return scopedStageBCache{inner: inner, scope: scope}
}
