// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package scaletozero

import (
	"testing"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/testutils"
)

func newPrivilegedTracker(t *testing.T) *bpfTracker {
	t.Helper()
	testutils.PrivilegedTest(t)
	require.NoError(t, rlimit.RemoveMemlock())

	m := bpf.NewMap("test_scale_to_zero", ciliumebpf.Hash,
		&scaleToZeroKey{}, &scaleToZeroValue{}, 16, unix.BPF_F_NO_PREALLOC)
	require.NoError(t, m.CreateUnpinned())
	t.Cleanup(func() { require.NoError(t, m.Close()) })

	return &bpfTracker{
		m:             m,
		names:         map[loadbalancer.ScaleToZeroKey]loadbalancer.ServiceName{},
		serviceCounts: map[serviceKey]int{},
	}
}

func TestPrivilegedBPFTracker(t *testing.T) {
	tr := newPrivilegedTracker(t)
	k1v4 := loadbalancer.ScaleToZeroKey{ID: 1, IPv6: false}
	k1v6 := loadbalancer.ScaleToZeroKey{ID: 1, IPv6: true}
	svc1 := loadbalancer.NewServiceName("default", "one")
	svc2 := loadbalancer.NewServiceName("default", "two")

	require.NoError(t, tr.Track(k1v4, svc1))
	require.NoError(t, tr.Track(k1v6, svc2))

	// Simulate datapath stamping a wake timestamp; routine re-Track preserves it.
	const stamp = uint64(123456789)
	require.NoError(t, tr.m.Update(toBPFKey(k1v4), &scaleToZeroValue{LastWake: stamp}))
	require.NoError(t, tr.Track(k1v4, svc1))

	got := map[loadbalancer.ScaleToZeroKey]uint64{}
	require.NoError(t, tr.Dump(func(k loadbalancer.ScaleToZeroKey, ts uint64) {
		got[k] = ts
	}))
	require.Equal(t, stamp, got[k1v4])

	// Simulate restart: Reset clears names, first Track clears stale timestamp, Prune drops k1v6.
	tr.Reset()
	require.NoError(t, tr.Track(k1v4, svc1))
	require.NoError(t, tr.Prune(func(k loadbalancer.ScaleToZeroKey) bool { return k == k1v4 }))

	got = map[loadbalancer.ScaleToZeroKey]uint64{}
	require.NoError(t, tr.Dump(func(k loadbalancer.ScaleToZeroKey, ts uint64) {
		got[k] = ts
	}))
	require.Equal(t, map[loadbalancer.ScaleToZeroKey]uint64{k1v4: 0}, got)

	name, ok := tr.Resolve(k1v4)
	require.True(t, ok)
	require.Equal(t, svc1, name)
	require.True(t, tr.IsServiceTracked("default", "one"))
	require.False(t, tr.IsServiceTracked("default", "two"))

	// Untrack removes entry and is idempotent on missing keys.
	require.NoError(t, tr.Untrack(k1v4))
	require.NoError(t, tr.Untrack(k1v4))
	require.False(t, tr.IsServiceTracked("default", "one"))
}
