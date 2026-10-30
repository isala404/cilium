// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package scaletozero

import (
	"errors"
	"fmt"
	"log/slog"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/hive/cell"
	"golang.org/x/sys/unix"

	datapathmaps "github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/ebpf"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/maps/registry"
)

// MapName is the name of the map as declared in bpf/lib/scale_to_zero.h.
const MapName = datapathmaps.CiliumScaleToZero

// Map tracks opted-in datapath IDs and attributes their signals to services.
// Node-address frontends exist only in BPF, so StateDB alone cannot resolve them.
type Map interface {
	// Track preserves the rate limiter when the service is already tracked.
	Track(id loadbalancer.ServiceID, name loadbalancer.ServiceName) error

	// Untrack opts the service back out. Untracking a service that is not
	// tracked is not an error.
	Untrack(id loadbalancer.ServiceID) error

	// Resolve returns the service name tracked by the current agent.
	Resolve(id loadbalancer.ServiceID) (loadbalancer.ServiceName, bool)

	// Reset clears name associations before restoring desired membership.
	// It leaves pinned BPF entries intact for reconciliation and pruning.
	Reset()

	// Dump calls fn for every tracked service, with the ktime (monotonic
	// nanoseconds since boot) at which the datapath last asked for the
	// service to be scaled up, or zero if it never did.
	Dump(fn func(id loadbalancer.ServiceID, lastWake uint64)) error
}

type scaleToZeroMap struct {
	m *ebpf.Map

	// names is written by the reconciler and read by the signal handler.
	mu    lock.RWMutex
	names map[loadbalancer.ServiceID]loadbalancer.ServiceName
}

// NewMap returns the scale-to-zero map, which is opened when the hive starts.
func NewMap(lc cell.Lifecycle, log *slog.Logger, reg *registry.MapRegistry) Map {
	m := &scaleToZeroMap{names: map[loadbalancer.ServiceID]loadbalancer.ServiceName{}}
	lc.Append(cell.Hook{
		OnStart: func(cell.HookContext) error {
			spec, err := reg.Get(MapName)
			if err != nil {
				return fmt.Errorf("get scale to zero map spec: %w", err)
			}

			m.m = ebpf.NewMap(log, spec)

			return m.m.OpenOrCreate()
		},
		OnStop: func(cell.HookContext) error {
			return m.m.Close()
		},
	})

	return m
}

func (m *scaleToZeroMap) Track(id loadbalancer.ServiceID, name loadbalancer.ServiceName) error {
	// UpdateNoExist preserves the datapath rate limiter across reconciliation.
	err := m.m.Update(uint16(id), uint64(0), ciliumebpf.UpdateNoExist)
	switch {
	case errors.Is(err, ciliumebpf.ErrKeyExist):
	case errors.Is(err, unix.E2BIG):
		return fmt.Errorf("cannot track service %d for scale-to-zero, %s is full at %d entries: %w",
			id, MapName, m.m.MaxEntries(), err)
	case err != nil:
		return fmt.Errorf("track scale-to-zero service %d: %w", id, err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.names[id] = name

	return nil
}

func (m *scaleToZeroMap) Untrack(id loadbalancer.ServiceID) error {
	m.mu.Lock()
	delete(m.names, id)
	m.mu.Unlock()

	err := m.m.Delete(uint16(id))
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("untrack scale-to-zero service %d: %w", id, err)
	}
	return nil
}

func (m *scaleToZeroMap) Resolve(id loadbalancer.ServiceID) (loadbalancer.ServiceName, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	name, found := m.names[id]
	return name, found
}

func (m *scaleToZeroMap) Dump(fn func(id loadbalancer.ServiceID, lastWake uint64)) error {
	var (
		key      uint16
		lastWake uint64
	)

	return m.m.IterateWithCallback(&key, &lastWake, func(k, v any) {
		fn(loadbalancer.ServiceID(*k.(*uint16)), *v.(*uint64))
	})
}

func (m *scaleToZeroMap) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.names)
}
