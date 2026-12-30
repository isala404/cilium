// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package scaletozero

import (
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	clocktesting "k8s.io/utils/clock/testing"

	"github.com/cilium/cilium/pkg/annotation"
	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/hive"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/signal"
	"github.com/cilium/cilium/pkg/time"
)

const testWindow = 5 * time.Minute

func wakeSignal(id loadbalancer.ServiceID, ipv6 bool) io.Reader {
	var v6 uint8
	if ipv6 {
		v6 = 1
	}
	var buf bytes.Buffer
	binary.Write(&buf, binary.NativeEndian, scaleFromZeroSignal{ID: uint16(id), IPv6: v6})
	return &buf
}

func newTestTracker(t *testing.T) *FakeTracker {
	t.Helper()
	tr := NewFakeTracker()
	require.NoError(t, tr.Track(loadbalancer.ScaleToZeroKey{ID: 1, IPv6: false}, loadbalancer.NewServiceName("test", "echo")))
	return tr
}

const expectedDemand = `
# HELP cilium_scale_to_zero_service_demand 1 while a scale-to-zero service has recent wake demand (activation-only signal; pair with a workload metric for scale-down)
# TYPE cilium_scale_to_zero_service_demand gauge
cilium_scale_to_zero_service_demand{name="echo",namespace="test"} 1
`

func TestServiceDemand(t *testing.T) {
	newDemand := func(t *testing.T) (*serviceDemand, *FakeTracker, *clocktesting.FakeClock) {
		t.Helper()
		tr := newTestTracker(t)
		clk := clocktesting.NewFakeClock(time.Now())
		return newServiceDemand(tr, testWindow, clk), tr, clk
	}

	t.Run("wake reports demand until expiry", func(t *testing.T) {
		d, _, clk := newDemand(t)

		data, err := d.handleWake(wakeSignal(1, false))
		require.NoError(t, err)
		require.Equal(t, signalMetricData, data)
		require.NoError(t, testutil.CollectAndCompare(d, strings.NewReader(expectedDemand)))

		clk.Step(testWindow - time.Second)
		require.NoError(t, testutil.CollectAndCompare(d, strings.NewReader(expectedDemand)))

		clk.Step(time.Second)
		require.Equal(t, 0, testutil.CollectAndCount(d))
		require.Empty(t, d.expiry)
	})

	t.Run("subsequent wake extends window", func(t *testing.T) {
		d, _, clk := newDemand(t)

		_, err := d.handleWake(wakeSignal(1, false))
		require.NoError(t, err)

		clk.Step(testWindow - time.Second)
		_, err = d.handleWake(wakeSignal(1, false))
		require.NoError(t, err)

		clk.Step(testWindow - time.Second)
		require.NoError(t, testutil.CollectAndCompare(d, strings.NewReader(expectedDemand)))
	})

	t.Run("untracked service or wrong family is ignored", func(t *testing.T) {
		d, _, _ := newDemand(t)

		data, err := d.handleWake(wakeSignal(2, false))
		require.NoError(t, err)
		require.Equal(t, "ignored", data)

		data, err = d.handleWake(wakeSignal(1, true))
		require.NoError(t, err)
		require.Equal(t, "ignored", data)
		require.Equal(t, 0, testutil.CollectAndCount(d))
	})

	t.Run("untracking drops active demand on next scrape", func(t *testing.T) {
		d, tr, _ := newDemand(t)

		_, err := d.handleWake(wakeSignal(1, false))
		require.NoError(t, err)
		require.NoError(t, testutil.CollectAndCompare(d, strings.NewReader(expectedDemand)))

		require.NoError(t, tr.Untrack(loadbalancer.ScaleToZeroKey{ID: 1, IPv6: false}))
		require.Equal(t, 0, testutil.CollectAndCount(d))
		require.Empty(t, d.expiry)
	})

	t.Run("same ID in v4 and v6 resolves independently", func(t *testing.T) {
		d, tr, _ := newDemand(t)
		require.NoError(t, tr.Track(loadbalancer.ScaleToZeroKey{ID: 1, IPv6: true}, loadbalancer.NewServiceName("test", "echo6")))

		_, err := d.handleWake(wakeSignal(1, true))
		require.NoError(t, err)
		require.Equal(t, 1, testutil.CollectAndCount(d))
	})

	t.Run("truncated payload returns error", func(t *testing.T) {
		d, _, _ := newDemand(t)
		_, err := d.handleWake(bytes.NewReader([]byte{0x1}))
		require.Error(t, err)
	})

	t.Run("nil reader signals shutdown cleanly", func(t *testing.T) {
		d, _, _ := newDemand(t)
		_, err := d.handleWake(nil)
		require.NoError(t, err)
	})
}

type fakeSignalManager struct {
	handlers map[signal.SignalType]signal.SignalHandler
}

func (f *fakeSignalManager) RegisterHandler(handler signal.SignalHandler, signals ...signal.SignalType) error {
	if f.handlers == nil {
		f.handlers = map[signal.SignalType]signal.SignalHandler{}
	}
	for _, s := range signals {
		f.handlers[s] = handler
	}
	return nil
}

func (f *fakeSignalManager) MuteSignals(...signal.SignalType) error   { return nil }
func (f *fakeSignalManager) UnmuteSignals(...signal.SignalType) error { return nil }

func TestRegisterDemand(t *testing.T) {
	t.Run("disabled registers neither handler nor metric", func(t *testing.T) {
		sm := &fakeSignalManager{}
		reg := metrics.NewRegistry(metrics.RegistryParams{})
		cfg := loadbalancer.DefaultConfig
		cfg.EnableScaleToZero = false

		require.NoError(t, registerDemand(demandParams{
			Logger:        slog.New(slog.DiscardHandler),
			Config:        cfg,
			Tracker:       bpf.MaybeMap[loadbalancer.ScaleToZeroTracker]{Optional: hive.None[loadbalancer.ScaleToZeroTracker]()},
			SignalManager: sm,
			Registry:      reg,
		}))
		require.NotContains(t, sm.handlers, signal.SignalScaleFromZero)
		families, err := reg.Gather()
		require.NoError(t, err)
		require.Empty(t, families)
	})

	t.Run("enabled wires handler and publishes gauge", func(t *testing.T) {
		sm := &fakeSignalManager{}
		reg := metrics.NewRegistry(metrics.RegistryParams{})
		cfg := loadbalancer.DefaultConfig
		cfg.EnableScaleToZero = true

		require.NoError(t, registerDemand(demandParams{
			Logger:        slog.New(slog.DiscardHandler),
			Config:        cfg,
			Tracker:       bpf.MaybeMap[loadbalancer.ScaleToZeroTracker]{Optional: hive.Some[loadbalancer.ScaleToZeroTracker](newTestTracker(t))},
			SignalManager: sm,
			Registry:      reg,
		}))

		handler, ok := sm.handlers[signal.SignalScaleFromZero]
		require.True(t, ok)

		data, err := handler(wakeSignal(1, false))
		require.NoError(t, err)
		require.Equal(t, signalMetricData, data)
		require.NoError(t, testutil.GatherAndCompare(reg, strings.NewReader(expectedDemand)))
	})
}

func TestServiceDemandConcurrentScrapes(t *testing.T) {
	tr := NewFakeTracker()
	for i := range 8 {
		require.NoError(t, tr.Track(
			loadbalancer.ScaleToZeroKey{ID: loadbalancer.ServiceID(i + 1)},
			loadbalancer.NewServiceName("test", string(rune('a'+i))),
		))
	}
	d := newServiceDemand(tr, testWindow, clocktesting.NewFakeClock(time.Now()))

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 100 {
				_, err := d.handleWake(wakeSignal(loadbalancer.ServiceID(i+1), false))
				assert.NoError(t, err)
				testutil.CollectAndCount(d)
			}
		})
	}
	wg.Wait()
	require.Equal(t, 8, testutil.CollectAndCount(d))
}

func TestServiceGetScaleToZero(t *testing.T) {
	tests := []struct {
		annotations map[string]string
		want        bool
	}{
		{nil, false},
		{map[string]string{}, false},
		{map[string]string{annotation.ServiceScaleToZero: "true"}, true},
		{map[string]string{annotation.ServiceScaleToZero: "TRUE"}, true},
		{map[string]string{annotation.ServiceScaleToZero: "false"}, false},
		{map[string]string{annotation.ServiceScaleToZero: "1"}, false},
	}
	for _, tc := range tests {
		svc := &loadbalancer.Service{Annotations: tc.annotations}
		require.Equal(t, tc.want, svc.GetScaleToZero())
	}
}

func TestFakeTracker(t *testing.T) {
	f := NewFakeTracker()
	k1v4 := loadbalancer.ScaleToZeroKey{ID: 1, IPv6: false}
	k1v6 := loadbalancer.ScaleToZeroKey{ID: 1, IPv6: true}
	svc1 := loadbalancer.NewServiceName("default", "one")
	svc2 := loadbalancer.NewServiceName("default", "two")

	require.NoError(t, f.Track(k1v4, svc1))
	f.SetLastWake(k1v4, 42)
	// Re-tracking an already-tracked key preserves the wake timestamp.
	require.NoError(t, f.Track(k1v4, svc1))
	require.NoError(t, f.Track(k1v6, svc2))

	name, ok := f.Resolve(k1v4)
	require.True(t, ok)
	require.Equal(t, svc1, name)
	require.True(t, f.IsServiceTracked("default", "one"))
	require.True(t, f.IsServiceTracked("default", "two"))

	// Simulate restart: Reset clears names, first Track resets stamp to 0, Prune drops stale keys.
	f.Reset()
	require.False(t, f.IsServiceTracked("default", "one"))
	require.NoError(t, f.Track(k1v4, svc1))
	require.NoError(t, f.Prune(func(k loadbalancer.ScaleToZeroKey) bool { return k == k1v4 }))

	dumped := map[loadbalancer.ScaleToZeroKey]uint64{}
	require.NoError(t, f.Dump(func(k loadbalancer.ScaleToZeroKey, ts uint64) {
		dumped[k] = ts
	}))
	require.Equal(t, map[loadbalancer.ScaleToZeroKey]uint64{k1v4: 0}, dumped)

	require.NoError(t, f.Untrack(k1v4))
	require.False(t, f.IsServiceTracked("default", "one"))
	require.NoError(t, f.Untrack(loadbalancer.ScaleToZeroKey{ID: 99}))
}
