// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package scaletozero

import (
	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/utils/clock"

	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/time"
)

const subsystem = "scale_to_zero"

// serviceDemand computes demand at scrape time so no metric series need pruning.
type serviceDemand struct {
	desc  *prometheus.Desc
	clock clock.PassiveClock

	mu     lock.Mutex
	expiry map[loadbalancer.ServiceName]time.Time
}

func newServiceDemand(clock clock.PassiveClock) *serviceDemand {
	return &serviceDemand{
		desc: prometheus.NewDesc(
			prometheus.BuildFQName(metrics.CiliumAgentNamespace, subsystem, "service_demand"),
			"1 while a scale-to-zero service is within its idle window since the last wake signal",
			[]string{"namespace", "name"}, nil),
		clock:  clock,
		expiry: map[loadbalancer.ServiceName]time.Time{},
	}
}

// wake puts a service in demand for the next window.
func (d *serviceDemand) wake(name loadbalancer.ServiceName, window time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.expiry[name] = d.clock.Now().Add(window)
}

func (d *serviceDemand) Describe(ch chan<- *prometheus.Desc) {
	ch <- d.desc
}

func (d *serviceDemand) Collect(ch chan<- prometheus.Metric) {
	now := d.clock.Now()

	d.mu.Lock()
	defer d.mu.Unlock()

	for name, expiry := range d.expiry {
		if !now.Before(expiry) {
			delete(d.expiry, name)
			continue
		}
		ch <- prometheus.MustNewConstMetric(d.desc, prometheus.GaugeValue, 1, name.Namespace(), name.Name())
	}
}

var _ prometheus.Collector = &serviceDemand{}
