// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package scaletozero tracks services opted into scale-to-zero and publishes
// wake demand signals so an external autoscaler can scale them up from zero.
package scaletozero

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"

	"github.com/cilium/hive"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/script"
	"k8s.io/utils/clock"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/signal"
	"github.com/cilium/cilium/pkg/testutils"
)

// TrackerCell provides the scale-to-zero BPF map tracker and its debug script
// command without requiring the full agent signal/metrics stack.
var TrackerCell = cell.Module(
	"scale-to-zero-tracker",
	"Tracks service entries opted into scale-to-zero",

	cell.Provide(provideTracker, scriptCommands),
)

// Cell wires scale-to-zero tracking, datapath wake signal handling, and the
// Prometheus demand collector into the agent.
var Cell = cell.Module(
	"scale-to-zero",
	"Publishes wake demand for services scaled to zero",

	TrackerCell,
	cell.Invoke(registerDemand),
)

type trackerParams struct {
	cell.In

	Lifecycle  cell.Lifecycle
	Log        *slog.Logger
	Config     loadbalancer.Config
	TestConfig *loadbalancer.TestConfig `optional:"true"`
	Registry   *registry.MapRegistry    `optional:"true"`
	Metrics    *metrics.Registry        `optional:"true"`
}

func provideTracker(p trackerParams) (bpf.MaybeMapOut[loadbalancer.ScaleToZeroTracker], error) {
	if !p.Config.EnableScaleToZero {
		if p.TestConfig == nil {
			// Remove any stale map pin left by a prior run with the flag enabled.
			bpf.Remove(bpf.MapPath(p.Log, MapName))
		}
		return bpf.NoneMap[loadbalancer.ScaleToZeroTracker](), nil
	}
	if p.TestConfig != nil && !testutils.IsPrivileged() {
		return bpf.SomeMap[loadbalancer.ScaleToZeroTracker](NewFakeTracker()), nil
	}
	if p.Registry == nil {
		return bpf.NoneMap[loadbalancer.ScaleToZeroTracker](), errors.New("no BPF map registry available for scale-to-zero map")
	}
	return bpf.SomeMap(newBPFTracker(p.Lifecycle, p.Registry, p.Metrics)), nil
}

type demandParams struct {
	cell.In

	Logger        *slog.Logger
	Config        loadbalancer.Config
	Tracker       bpf.MaybeMap[loadbalancer.ScaleToZeroTracker]
	SignalManager signal.SignalManager
	Registry      *metrics.Registry
}

func registerDemand(p demandParams) error {
	tracker, ok := p.Tracker.Get()
	if !ok {
		return nil
	}

	demand := newServiceDemand(tracker, p.Config.ScaleToZeroDemandDuration, clock.RealClock{})
	p.Registry.MustRegister(demand)

	if err := p.SignalManager.RegisterHandler(demand.handleWake, signal.SignalScaleFromZero); err != nil {
		return fmt.Errorf("register scale-from-zero signal handler: %w", err)
	}

	p.Logger.Info("Scale-to-zero wake signaling enabled", logfields.Duration, p.Config.ScaleToZeroDemandDuration)
	return nil
}

func scriptCommands(trackerOpt bpf.MaybeMap[loadbalancer.ScaleToZeroTracker]) hive.ScriptCmdsOut {
	return hive.NewScriptCmds(map[string]script.Cmd{
		"lb/scale-to-zero-dump": script.Command(
			script.CmdUsage{
				Summary: "Dump service entries tracked for scale-to-zero",
				Args:    "(output file)",
			},
			func(s *script.State, args ...string) (script.WaitFunc, error) {
				return func(s *script.State) (stdout string, stderr string, err error) {
					tracker, ok := trackerOpt.Get()
					if !ok {
						return "", "", nil
					}
					var lines []string
					if err = tracker.Dump(func(key loadbalancer.ScaleToZeroKey, _ uint64) {
						family := "v4"
						if key.IPv6 {
							family = "v6"
						}
						nameStr := "<unknown>"
						if name, found := tracker.Resolve(key); found {
							nameStr = name.String()
						}
						lines = append(lines, fmt.Sprintf("SCALETOZERO: FAMILY=%s NAME=%s", family, nameStr))
					}); err != nil {
						return
					}
					slices.Sort(lines)

					var b strings.Builder
					for _, line := range lines {
						b.WriteString(line)
						b.WriteByte('\n')
					}
					if len(args) == 1 {
						err = os.WriteFile(s.Path(args[0]), []byte(b.String()), 0644)
					} else {
						stdout = b.String()
					}
					return
				}, nil
			},
		),
	})
}
