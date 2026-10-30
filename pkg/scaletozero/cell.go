// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package scaletozero publishes the demand for services that are scaled to
// zero, so that an autoscaler can scale them back up.
package scaletozero

import (
	"fmt"
	"log/slog"

	"github.com/cilium/hive/cell"
	"k8s.io/utils/clock"

	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/logging/logfields"
	scaletozeromap "github.com/cilium/cilium/pkg/maps/scaletozero"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/signal"
)

var Cell = cell.Module(
	"scale-to-zero",
	"Publishes the demand for services that are scaled to zero",

	cell.ProvidePrivate(func() *serviceDemand { return newServiceDemand(clock.RealClock{}) }),
	cell.Invoke(registerDemandTracker),
)

type params struct {
	cell.In

	Logger         *slog.Logger
	Config         loadbalancer.Config
	ScaleToZeroMap scaletozeromap.Map
	SignalManager  signal.SignalManager
	Demand         *serviceDemand
	Registry       *metrics.Registry
}

func registerDemandTracker(p params) error {
	if !p.Config.EnableScaleToZero {
		return nil
	}

	p.Registry.MustRegister(p.Demand)

	tracker := &demandTracker{
		services: p.ScaleToZeroMap,
		window:   p.Config.ScaleToZeroIdleTimeout,
		demand:   p.Demand,
	}
	if err := p.SignalManager.RegisterHandler(tracker.handleWake, signal.SignalScaleFromZero); err != nil {
		return fmt.Errorf("failed to set up signal handler for scale-from-zero events: %w", err)
	}

	p.Logger.Info("Publishing demand for scale-to-zero services", logfields.Timeout, p.Config.ScaleToZeroIdleTimeout)

	return nil
}
