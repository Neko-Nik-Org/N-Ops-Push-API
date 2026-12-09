package gateway

import (
	"context"
	"sync"
)

// MemoryStore is an in-memory Store for tests and local experiments.
type MemoryStore struct {
	mu      sync.Mutex
	devices map[string]Device
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{devices: map[string]Device{}} }

func (m *MemoryStore) Upsert(_ context.Context, d Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.devices[d.Identifier]; ok {
		if old.SignerKeyPEM != d.SignerKeyPEM {
			return ErrKeyMismatch
		}
		d.CreatedAt = old.CreatedAt
	}
	m.devices[d.Identifier] = d
	return nil
}

func (m *MemoryStore) Get(_ context.Context, id string) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return Device{}, ErrNotFound
	}
	return d, nil
}

func (m *MemoryStore) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.devices, id)
	return nil
}

func (m *MemoryStore) Count(context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.devices), nil
}
