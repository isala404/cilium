/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include <bpf/config/node.h>

#include "map_defs.h"
#include "signal.h"
#include "time.h"

struct scale_to_zero_key {
	__u16 id;
	__u8 ipv6;
	__u8 pad;
};

/* Host-order (service ID, IP family) entries opted into scale-to-zero. The
 * agent owns membership; the datapath stamps values with monotonic ktime to
 * rate-limit wake signals. Sized to the full u16 ID space across IPv4 and IPv6
 * with BPF_F_NO_PREALLOC so unused entries allocate no memory and the map cannot
 * exhaust.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct scale_to_zero_key);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 131072);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} cilium_scale_to_zero __section_maps_btf;

#define SCALE_TO_ZERO_WAKE_INTERVAL	(30 * NSEC_PER_SEC)

static __always_inline __u64 *
scale_to_zero_lookup(__u16 rev_nat_index, bool ipv6)
{
	struct scale_to_zero_key key = {
		.id = bpf_ntohs(rev_nat_index),
		.ipv6 = ipv6 ? 1 : 0,
	};

	if (!CONFIG(enable_scale_to_zero))
		return NULL;

	return map_lookup_elem(&cilium_scale_to_zero, &key);
}

static __always_inline bool
scale_to_zero_is_tracked(__u16 rev_nat_index, bool ipv6)
{
	return scale_to_zero_lookup(rev_nat_index, ipv6) != NULL;
}

/* Signal to the agent that a scaled-to-zero service is receiving traffic,
 * rate-limited to once per SCALE_TO_ZERO_WAKE_INTERVAL. Returns true if the
 * service is tracked so callers hold the packet instead of rejecting it.
 */
static __always_inline bool
scale_to_zero_wake(const struct __ctx_buff *ctx, __u16 rev_nat_index, bool ipv6)
{
	__u64 *last_wake = scale_to_zero_lookup(rev_nat_index, ipv6);
	__u64 prev, now;

	if (!last_wake)
		return false;

	prev = READ_ONCE(*last_wake);
	now = ktime_get_ns();
	if (!prev || now - prev >= SCALE_TO_ZERO_WAKE_INTERVAL) {
		if (send_signal_scale_from_zero(ctx, bpf_ntohs(rev_nat_index),
						ipv6 ? 1 : 0) == 0)
			WRITE_ONCE(*last_wake, now);
	}

	return true;
}
