// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package scaletozero

import (
	"encoding/binary"
	"io"

	"github.com/cilium/cilium/pkg/byteorder"
	"github.com/cilium/cilium/pkg/loadbalancer"
	scaletozeromap "github.com/cilium/cilium/pkg/maps/scaletozero"
	"github.com/cilium/cilium/pkg/time"
)

// signalMetricData describes a scale-from-zero signal for the signals metric.
// The service is deliberately left out: it would become a metric label.
const signalMetricData = "wake"

type demandTracker struct {
	services scaletozeromap.Map
	window   time.Duration
	demand   *serviceDemand
}

// handleWake is the [signal.SignalHandler] for SignalScaleFromZero.
func (t *demandTracker) handleWake(reader io.Reader) (string, error) {
	if reader == nil {
		// The signal manager is shutting down.
		return "", nil
	}

	var revNATIndex uint32
	if err := binary.Read(reader, binary.NativeEndian, &revNATIndex); err != nil {
		return "", err
	}
	// The datapath sends the service ID as it stores it, in network byte order.
	id := loadbalancer.ServiceID(byteorder.NetworkToHost16(uint16(revNATIndex)))

	name, found := t.services.Resolve(id)
	if !found {
		return "ignored", nil
	}
	t.demand.wake(name, t.window)

	return signalMetricData, nil
}
