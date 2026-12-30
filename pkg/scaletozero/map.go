// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package scaletozero

import (
	"errors"
	"fmt"
	"strconv"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/hive/cell"

	"github.com/cilium/cilium/pkg/bpf"
	datapathmaps "github.com/cilium/cilium/pkg/datapath/maps"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/metrics"
)

// MapName is the name of the pinned BPF map declared in bpf/lib/scale_to_zero.h.
const MapName = datapathmaps.CiliumScaleToZero

// scaleToZeroKey must match 'struct scale_to_zero_key' in bpf/lib/scale_to_zero.h.
type scaleToZeroKey struct {
	ID   uint16 `align:"id"`
	IPv6 uint8  `align:"ipv6"`
	Pad  uint8  `align:"pad"`
}

func (k *scaleToZeroKey) New() bpf.MapKey { return &scaleToZeroKey{} }

func (k *scaleToZeroKey) String() string {
	family := "v4"
	if k.IPv6 != 0 {
		family = "v6"
	}
	return fmt.Sprintf("%d/%s", k.ID, family)
}

func toBPFKey(key loadbalancer.ScaleToZeroKey) *scaleToZeroKey {
	var ipv6 uint8
	if key.IPv6 {
		ipv6 = 1
	}
	return &scaleToZeroKey{
		ID:   uint16(key.ID),
		IPv6: ipv6,
	}
}

func fromBPFKey(k *scaleToZeroKey) loadbalancer.ScaleToZeroKey {
	return loadbalancer.ScaleToZeroKey{
		ID:   loadbalancer.ServiceID(k.ID),
		IPv6: k.IPv6 != 0,
	}
}

// scaleToZeroValue stores the monotonic ktime of the last emitted wake signal.
type scaleToZeroValue struct {
	LastWake uint64
}

func (v *scaleToZeroValue) New() bpf.MapValue { return &scaleToZeroValue{} }
func (v *scaleToZeroValue) String() string    { return strconv.FormatUint(v.LastWake, 10) }

type serviceKey struct {
	namespace string
	name      string
}

type bpfTracker struct {
	m *bpf.Map

	mu            lock.RWMutex
	names         map[loadbalancer.ScaleToZeroKey]loadbalancer.ServiceName
	serviceCounts map[serviceKey]int
}

func newBPFTracker(lc cell.Lifecycle, reg *registry.MapRegistry, metricsReg *metrics.Registry) loadbalancer.ScaleToZeroTracker {
	t := &bpfTracker{
		names:         map[loadbalancer.ScaleToZeroKey]loadbalancer.ServiceName{},
		serviceCounts: map[serviceKey]int{},
	}
	lc.Append(cell.Hook{
		OnStart: func(cell.HookContext) error {
			m, err := bpf.NewMapFromRegistry(reg, MapName, &scaleToZeroKey{}, &scaleToZeroValue{})
			if err != nil {
				return fmt.Errorf("create scale-to-zero map: %w", err)
			}
			if metricsReg != nil {
				m.WithPressureMetric(metricsReg)
			}
			if err := m.OpenOrCreate(); err != nil {
				return fmt.Errorf("open scale-to-zero map: %w", err)
			}
			t.m = m
			return nil
		},
		OnStop: func(cell.HookContext) error {
			if t.m == nil {
				return nil
			}
			return t.m.Close()
		},
	})
	return t
}

func (t *bpfTracker) Track(key loadbalancer.ScaleToZeroKey, name loadbalancer.ServiceName) error {
	if t.m == nil {
		return errors.New("scale-to-zero map not started")
	}

	t.mu.RLock()
	_, alreadyTracked := t.names[key]
	t.mu.RUnlock()

	k := toBPFKey(key)
	v := &scaleToZeroValue{}
	var err error
	if alreadyTracked {
		// Preserve the datapath rate-limit timestamp across routine reconciles.
		err = t.m.UpdateNoExist(k, v)
		if errors.Is(err, ciliumebpf.ErrKeyExist) {
			err = nil
		}
	} else {
		// First track after startup (or fresh service): clear any stale pre-restart
		// timestamp so cold traffic wakes immediately while in-memory demand is empty.
		err = t.m.Update(k, v)
	}
	if err != nil {
		return fmt.Errorf("track scale-to-zero service %s: %w", k, err)
	}

	t.mu.Lock()
	if prev, ok := t.names[key]; ok {
		t.decServiceLocked(prev)
	}
	t.names[key] = name
	t.incServiceLocked(name)
	t.mu.Unlock()
	return nil
}

func (t *bpfTracker) Untrack(key loadbalancer.ScaleToZeroKey) error {
	if t.m == nil {
		return errors.New("scale-to-zero map not started")
	}

	t.mu.RLock()
	_, tracked := t.names[key]
	t.mu.RUnlock()
	if !tracked {
		return nil
	}

	if _, err := t.m.SilentDelete(toBPFKey(key)); err != nil {
		return fmt.Errorf("untrack scale-to-zero service %s: %w", toBPFKey(key), err)
	}

	t.mu.Lock()
	if prev, ok := t.names[key]; ok {
		t.decServiceLocked(prev)
		delete(t.names, key)
	}
	t.mu.Unlock()
	return nil
}

func (t *bpfTracker) Resolve(key loadbalancer.ScaleToZeroKey) (loadbalancer.ServiceName, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	name, ok := t.names[key]
	return name, ok
}

func (t *bpfTracker) IsServiceTracked(namespace, name string) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.serviceCounts[serviceKey{namespace: namespace, name: name}] > 0
}

func (t *bpfTracker) Reset() {
	t.mu.Lock()
	clear(t.names)
	clear(t.serviceCounts)
	t.mu.Unlock()
}

func (t *bpfTracker) Dump(fn func(key loadbalancer.ScaleToZeroKey, lastWake uint64)) error {
	if t.m == nil {
		return nil
	}
	return t.m.DumpWithCallback(func(k bpf.MapKey, v bpf.MapValue) {
		fn(fromBPFKey(k.(*scaleToZeroKey)), v.(*scaleToZeroValue).LastWake)
	})
}

func (t *bpfTracker) Prune(keep func(loadbalancer.ScaleToZeroKey) bool) error {
	if t.m == nil {
		return nil
	}
	var stale []loadbalancer.ScaleToZeroKey
	if err := t.Dump(func(key loadbalancer.ScaleToZeroKey, _ uint64) {
		if !keep(key) {
			stale = append(stale, key)
		}
	}); err != nil {
		return err
	}

	var errs []error
	for _, key := range stale {
		if _, err := t.m.SilentDelete(toBPFKey(key)); err != nil {
			errs = append(errs, fmt.Errorf("prune scale-to-zero service %s: %w", toBPFKey(key), err))
			continue
		}
		t.mu.Lock()
		if prev, ok := t.names[key]; ok {
			t.decServiceLocked(prev)
			delete(t.names, key)
		}
		t.mu.Unlock()
	}
	return errors.Join(errs...)
}

func (t *bpfTracker) incServiceLocked(name loadbalancer.ServiceName) {
	t.serviceCounts[serviceKey{namespace: name.Namespace(), name: name.Name()}]++
}

func (t *bpfTracker) decServiceLocked(name loadbalancer.ServiceName) {
	k := serviceKey{namespace: name.Namespace(), name: name.Name()}
	if n := t.serviceCounts[k]; n <= 1 {
		delete(t.serviceCounts, k)
	} else {
		t.serviceCounts[k] = n - 1
	}
}

// FakeTracker is an in-memory ScaleToZeroTracker for unit and script tests.
// Reset clears name associations while retaining entries to model pinned BPF
// map state across agent restarts.
type FakeTracker struct {
	mu            lock.RWMutex
	entries       map[loadbalancer.ScaleToZeroKey]uint64
	names         map[loadbalancer.ScaleToZeroKey]loadbalancer.ServiceName
	serviceCounts map[serviceKey]int
}

func NewFakeTracker() *FakeTracker {
	return &FakeTracker{
		entries:       map[loadbalancer.ScaleToZeroKey]uint64{},
		names:         map[loadbalancer.ScaleToZeroKey]loadbalancer.ServiceName{},
		serviceCounts: map[serviceKey]int{},
	}
}

func (f *FakeTracker) Track(key loadbalancer.ScaleToZeroKey, name loadbalancer.ServiceName) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if prev, alreadyTracked := f.names[key]; alreadyTracked {
		k := serviceKey{namespace: prev.Namespace(), name: prev.Name()}
		if n := f.serviceCounts[k]; n <= 1 {
			delete(f.serviceCounts, k)
		} else {
			f.serviceCounts[k] = n - 1
		}
	} else {
		f.entries[key] = 0
	}
	f.names[key] = name
	f.serviceCounts[serviceKey{namespace: name.Namespace(), name: name.Name()}]++
	return nil
}

func (f *FakeTracker) Untrack(key loadbalancer.ScaleToZeroKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if prev, ok := f.names[key]; ok {
		k := serviceKey{namespace: prev.Namespace(), name: prev.Name()}
		if n := f.serviceCounts[k]; n <= 1 {
			delete(f.serviceCounts, k)
		} else {
			f.serviceCounts[k] = n - 1
		}
		delete(f.names, key)
	}
	delete(f.entries, key)
	return nil
}

func (f *FakeTracker) Resolve(key loadbalancer.ScaleToZeroKey) (loadbalancer.ServiceName, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	name, ok := f.names[key]
	return name, ok
}

func (f *FakeTracker) IsServiceTracked(namespace, name string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.serviceCounts[serviceKey{namespace: namespace, name: name}] > 0
}

func (f *FakeTracker) Reset() {
	f.mu.Lock()
	clear(f.names)
	clear(f.serviceCounts)
	f.mu.Unlock()
}

func (f *FakeTracker) Dump(fn func(key loadbalancer.ScaleToZeroKey, lastWake uint64)) error {
	f.mu.RLock()
	snapshot := make(map[loadbalancer.ScaleToZeroKey]uint64, len(f.entries))
	for k, ts := range f.entries {
		snapshot[k] = ts
	}
	f.mu.RUnlock()

	for k, ts := range snapshot {
		fn(k, ts)
	}
	return nil
}

func (f *FakeTracker) Prune(keep func(loadbalancer.ScaleToZeroKey) bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for key := range f.entries {
		if !keep(key) {
			delete(f.entries, key)
			if prev, ok := f.names[key]; ok {
				sk := serviceKey{namespace: prev.Namespace(), name: prev.Name()}
				if n := f.serviceCounts[sk]; n <= 1 {
					delete(f.serviceCounts, sk)
				} else {
					f.serviceCounts[sk] = n - 1
				}
				delete(f.names, key)
			}
		}
	}
	return nil
}

// SetLastWake records a simulated datapath wake timestamp for key in tests.
func (f *FakeTracker) SetLastWake(key loadbalancer.ScaleToZeroKey, ts uint64) {
	f.mu.Lock()
	f.entries[key] = ts
	f.mu.Unlock()
}

var _ loadbalancer.ScaleToZeroTracker = (*bpfTracker)(nil)
var _ loadbalancer.ScaleToZeroTracker = (*FakeTracker)(nil)
