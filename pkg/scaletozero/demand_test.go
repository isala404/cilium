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
	"github.com/stretchr/testify/require"
	clocktesting "k8s.io/utils/clock/testing"

	"github.com/cilium/cilium/pkg/byteorder"
	"github.com/cilium/cilium/pkg/loadbalancer"
	scaletozerofake "github.com/cilium/cilium/pkg/maps/scaletozero/fake"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/signal"
	"github.com/cilium/cilium/pkg/time"
)

const window = 5 * time.Minute

// wakeSignal is the payload the datapath sends with a scale-from-zero signal:
// the service ID in network byte order, widened to the size of the union member.
func wakeSignal(id loadbalancer.ServiceID) io.Reader {
	var buf bytes.Buffer
	binary.Write(&buf, binary.NativeEndian, uint32(byteorder.HostToNetwork16(uint16(id))))
	return &buf
}

// newTestServices returns a scale-to-zero map tracking ID 1 for "test/echo".
func newTestServices(t *testing.T) *scaletozerofake.FakeScaleToZeroMap {
	t.Helper()

	m := scaletozerofake.NewFakeScaleToZeroMap()
	require.NoError(t, m.Track(1, loadbalancer.NewServiceName("test", "echo")))

	return m
}

// newTestTracker returns a tracker for a service "test/echo" with ID 1.
func newTestTracker(t *testing.T) (*demandTracker, *clocktesting.FakeClock) {
	t.Helper()

	clock := clocktesting.NewFakeClock(time.Now())
	return &demandTracker{
		services: newTestServices(t),
		window:   window,
		demand:   newServiceDemand(clock),
	}, clock
}

const expectedDemand = `
# HELP cilium_scale_to_zero_service_demand 1 while a scale-to-zero service is within its idle window since the last wake signal
# TYPE cilium_scale_to_zero_service_demand gauge
cilium_scale_to_zero_service_demand{name="echo",namespace="test"} 1
`

func TestDemandTracker(t *testing.T) {
	t.Run("wake puts the service in demand", func(t *testing.T) {
		tracker, clock := newTestTracker(t)

		data, err := tracker.handleWake(wakeSignal(1))
		require.NoError(t, err)
		require.Equal(t, signalMetricData, data)
		require.NoError(t, testutil.CollectAndCompare(tracker.demand, strings.NewReader(expectedDemand)))

		// Still in demand just before the window closes.
		clock.Step(window - time.Second)
		require.NoError(t, testutil.CollectAndCompare(tracker.demand, strings.NewReader(expectedDemand)))
	})

	t.Run("demand expires with the window", func(t *testing.T) {
		tracker, clock := newTestTracker(t)

		_, err := tracker.handleWake(wakeSignal(1))
		require.NoError(t, err)

		clock.Step(window)
		require.Equal(t, 0, testutil.CollectAndCount(tracker.demand))
		require.Empty(t, tracker.demand.expiry, "expired services are dropped on scrape")
	})

	t.Run("a wake extends the window", func(t *testing.T) {
		tracker, clock := newTestTracker(t)

		_, err := tracker.handleWake(wakeSignal(1))
		require.NoError(t, err)

		clock.Step(window - time.Second)
		_, err = tracker.handleWake(wakeSignal(1))
		require.NoError(t, err)

		clock.Step(window - time.Second)
		require.NoError(t, testutil.CollectAndCompare(tracker.demand, strings.NewReader(expectedDemand)))
	})

	t.Run("signal for an untracked service is dropped", func(t *testing.T) {
		tracker, _ := newTestTracker(t)

		data, err := tracker.handleWake(wakeSignal(2))
		require.NoError(t, err)
		require.Equal(t, "ignored", data)
		require.Equal(t, 0, testutil.CollectAndCount(tracker.demand))
	})

	t.Run("the payload the datapath writes decodes to a service ID", func(t *testing.T) {
		// The wire payload widens a network-order u16 to a native-order u32.
		if binary.NativeEndian.Uint32([]byte{0x00, 0x01, 0x00, 0x00}) != 0x0100 {
			t.Skip("byte literal describes a little-endian host")
		}

		tracker, _ := newTestTracker(t)

		_, err := tracker.handleWake(bytes.NewReader([]byte{0x00, 0x01, 0x00, 0x00}))
		require.NoError(t, err)
		require.NoError(t, testutil.CollectAndCompare(tracker.demand, strings.NewReader(expectedDemand)))
	})

	t.Run("truncated signal is an error", func(t *testing.T) {
		tracker, _ := newTestTracker(t)

		_, err := tracker.handleWake(bytes.NewReader([]byte{0x1}))
		require.Error(t, err)
	})

	t.Run("closing the handler is not an error", func(t *testing.T) {
		tracker, _ := newTestTracker(t)

		_, err := tracker.handleWake(nil)
		require.NoError(t, err)
	})
}

// fakeSignalManager keeps the handler registered for each signal so that a test
// can feed it what the datapath would send.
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

func TestRegisterDemandTracker(t *testing.T) {
	newParams := func(sm signal.SignalManager, enabled bool) params {
		cfg := loadbalancer.DefaultConfig
		cfg.EnableScaleToZero = enabled

		return params{
			Logger:         slog.New(slog.DiscardHandler),
			Config:         cfg,
			ScaleToZeroMap: newTestServices(t),
			SignalManager:  sm,
			Demand:         newServiceDemand(clocktesting.NewFakeClock(time.Now())),
			Registry:       metrics.NewRegistry(metrics.RegistryParams{}),
		}
	}

	t.Run("disabled does not register a handler or collector", func(t *testing.T) {
		sm := &fakeSignalManager{}
		p := newParams(sm, false)
		require.NoError(t, registerDemandTracker(p))

		require.NotContains(t, sm.handlers, signal.SignalScaleFromZero)
		families, err := p.Registry.Gather()
		require.NoError(t, err)
		require.Empty(t, families)
	})

	t.Run("enabled publishes the demand a wake reports", func(t *testing.T) {
		sm := &fakeSignalManager{}
		p := newParams(sm, true)
		require.NoError(t, registerDemandTracker(p))

		handler, ok := sm.handlers[signal.SignalScaleFromZero]
		require.True(t, ok)

		data, err := handler(wakeSignal(1))
		require.NoError(t, err)
		require.Equal(t, signalMetricData, data)
		require.NoError(t, testutil.GatherAndCompare(p.Registry, strings.NewReader(expectedDemand)))
	})
}

func TestServiceDemandConcurrentScrapes(t *testing.T) {
	demand := newServiceDemand(clocktesting.NewFakeClock(time.Now()))
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			name := loadbalancer.NewServiceName("test", string(rune('a'+i)))
			for range 100 {
				demand.wake(name, window)
				testutil.CollectAndCount(demand)
			}
		})
	}
	wg.Wait()
	require.Equal(t, 8, testutil.CollectAndCount(demand))
}
