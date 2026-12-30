// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package scaletozero

import (
	"encoding/binary"
	"io"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/utils/clock"

	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/time"
)

const (
	subsystem        = "scale_to_zero"
	signalMetricData = "wake"
)

// scaleFromZeroSignal matches signal_msg.scale_from_zero in bpf/lib/signal.h.
type scaleFromZeroSignal struct {
	ID   uint16
	IPv6 uint8
	Pad  uint8
}

// serviceDemand handles datapath wake signals and computes active demand at
// scrape time so expired series need no background cleanup.
type serviceDemand struct {
	tracker loadbalancer.ScaleToZeroTracker
	window  time.Duration
	clock   clock.PassiveClock
	desc    *prometheus.Desc

	mu     lock.Mutex
	expiry map[serviceKey]time.Time
}

func newServiceDemand(tracker loadbalancer.ScaleToZeroTracker, window time.Duration, clk clock.PassiveClock) *serviceDemand {
	return &serviceDemand{
		tracker: tracker,
		window:  window,
		clock:   clk,
		desc: prometheus.NewDesc(
			prometheus.BuildFQName(metrics.CiliumAgentNamespace, subsystem, "service_demand"),
			"1 while a scale-to-zero service has recent wake demand (activation-only signal; pair with a workload metric for scale-down)",
			[]string{"namespace", "name"}, nil,
		),
		expiry: map[serviceKey]time.Time{},
	}
}

func (d *serviceDemand) handleWake(reader io.Reader) (string, error) {
	if reader == nil {
		return "", nil
	}

	var sig scaleFromZeroSignal
	if err := binary.Read(reader, binary.NativeEndian, &sig); err != nil {
		return "", err
	}

	key := loadbalancer.ScaleToZeroKey{
		ID:   loadbalancer.ServiceID(sig.ID),
		IPv6: sig.IPv6 != 0,
	}
	name, ok := d.tracker.Resolve(key)
	if !ok {
		return "ignored", nil
	}

	sk := serviceKey{namespace: name.Namespace(), name: name.Name()}
	d.mu.Lock()
	d.expiry[sk] = d.clock.Now().Add(d.window)
	d.mu.Unlock()

	return signalMetricData, nil
}

func (d *serviceDemand) Describe(ch chan<- *prometheus.Desc) {
	ch <- d.desc
}

func (d *serviceDemand) Collect(ch chan<- prometheus.Metric) {
	now := d.clock.Now()

	d.mu.Lock()
	defer d.mu.Unlock()

	for sk, expiry := range d.expiry {
		if !now.Before(expiry) || !d.tracker.IsServiceTracked(sk.namespace, sk.name) {
			delete(d.expiry, sk)
			continue
		}
		ch <- prometheus.MustNewConstMetric(d.desc, prometheus.GaugeValue, 1, sk.namespace, sk.name)
	}
}

var _ prometheus.Collector = (*serviceDemand)(nil)
