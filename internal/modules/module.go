package modules

import (
	"context"
	"fmt"
	"net/netip"
	"sync"

	"btgg_ipguard/internal/config"
)

type Result struct {
	Prefixes []netip.Prefix
	Summary  string
}

type Module interface {
	Key() string
	Fetch(ctx context.Context, cfg config.BlocksetConfig) (Result, error)
}

var (
	registryMu sync.RWMutex
	registry   = make(map[string]Module)
)

func Register(m Module) {
	registryMu.Lock()
	defer registryMu.Unlock()
	registry[m.Key()] = m
}

func Get(key string) (Module, error) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	m, ok := registry[key]
	if !ok {
		return nil, fmt.Errorf("module %s not registered", key)
	}
	return m, nil
}

func Keys() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, len(registry))
	for key := range registry {
		out = append(out, key)
	}
	return out
}
