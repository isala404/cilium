// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

#define ENABLE_IPV4		1

#define CLIENT_IP		v4_pod_one
#define CLIENT_PORT		tcp_src_one
#define BACKEND_IP		v4_pod_two
#define BACKEND_PORT		__bpf_htons(8080)

#define TRACKED_IP		v4_svc_one
#define TRACKED_REVNAT		__bpf_htons(0x1234)
#define UNTRACKED_IP		v4_svc_two
#define UNTRACKED_REVNAT	__bpf_htons(2)
#define RATELIMITED_IP		v4_svc_three
#define RATELIMITED_REVNAT	__bpf_htons(3)
#define ACTIVE_IP		v4_ext_one
#define ACTIVE_REVNAT		__bpf_htons(4)

static volatile const __u8 *client_mac = mac_one;
static volatile const __u8 *lb_mac = mac_two;

/* Intercept perf signals emitted to cilium_signals so tests verify both
 * delivery and payload directly.
 */
struct recorded_signal {
	__u32 count;
	__u32 signal_nr;
	__u16 id;
	__u8 ipv6;
	__u8 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct recorded_signal);
	__uint(max_entries, 1);
} signal_record_map __section_maps_btf;

#undef ctx_event_output
#define ctx_event_output test_ctx_event_output
static __always_inline long
test_ctx_event_output(const struct __ctx_buff *ctx __maybe_unused, void *map __maybe_unused,
		      __u64 flags __maybe_unused, void *data, __u64 size)
{
	__u32 zero = 0;
	struct recorded_signal *rec;

	if (size == 8) {
		__u32 *words = data;

		if (words[0] == 2) { /* SIGNAL_SCALE_FROM_ZERO */
			rec = map_lookup_elem(&signal_record_map, &zero);
			if (rec) {
				rec->count++;
				rec->signal_nr = words[0];
				rec->id = (__u16)(words[1] & 0xffff);
				rec->ipv6 = (__u8)((words[1] >> 16) & 0xff);
			}
		}
	}
	return 0;
}

#include "lib/bpf_lxc.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(union v4addr, endpoint_ipv4, { .be32 = v4_pod_one })
/* Full socket LB turns BASE_PER_PACKET_LB off; enable_scale_to_zero keeps
 * per-packet LB active for tracked services only.
 */
ASSIGN_CONFIG(struct socket_lb_config, socket_lb, { .enable_full = true })
ASSIGN_CONFIG(bool, enable_scale_to_zero, true)
ASSIGN_CONFIG(bool, enable_service_no_backend_response, true)
ASSIGN_CONFIG(bool, enable_no_service_endpoints_routable, true)

#include "lib/endpoint.h"
#include "lib/ipcache.h"
#include "lib/lb.h"
#include "lib/policy.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 1);
} saved_stamp_map __section_maps_btf;

static __always_inline void reset_signal_record(void)
{
	__u32 zero = 0;
	struct recorded_signal empty = {};

	map_update_elem(&signal_record_map, &zero, &empty, BPF_ANY);
}

static __always_inline int build_packet(struct __ctx_buff *ctx, __be32 svc_ip)
{
	struct pktgen builder;
	struct tcphdr *l4;
	void *data;

	pktgen__init(&builder, ctx);

	l4 = pktgen__push_ipv4_tcp_packet(&builder,
					  (__u8 *)client_mac, (__u8 *)lb_mac,
					  CLIENT_IP, svc_ip,
					  CLIENT_PORT, tcp_svc_one);
	if (!l4)
		return TEST_ERROR;

	data = pktgen__push_data(&builder, default_data, sizeof(default_data));
	if (!data)
		return TEST_ERROR;

	pktgen__finish(&builder);
	return 0;
}

PKTGEN("tc", "tc_lb_scale_to_zero_hold")
int hold_pktgen(struct __ctx_buff *ctx)
{
	return build_packet(ctx, TRACKED_IP);
}

SETUP("tc", "tc_lb_scale_to_zero_hold")
int hold_setup(struct __ctx_buff *ctx)
{
	reset_signal_record();
	lb_v4_add_service(TRACKED_IP, tcp_svc_one, IPPROTO_TCP, 0, TRACKED_REVNAT);
	lb_track_scale_to_zero(TRACKED_REVNAT, false, 0);
	policy_add_egress_allow_all_entry();

	return pod_send_packet(ctx);
}

CHECK("tc", "tc_lb_scale_to_zero_hold")
int hold_check(const struct __ctx_buff *ctx)
{
	struct metrics_key mkey = {
		.reason = -DROP_SERVICE_SCALED_TO_ZERO,
		.dir = METRIC_EGRESS,
	};
	struct scale_to_zero_key skey = {
		.id = __bpf_ntohs(TRACKED_REVNAT),
		.ipv6 = 0,
	};
	__u32 zero = 0;
	struct recorded_signal *rec;
	__u32 *status_code;
	struct iphdr *l3;
	__u64 *stamp;
	void *data_end;
	void *data;

	test_init();

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	assert(*status_code == TC_ACT_SHOT);
	assert_metrics_count(mkey, 1);

	l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct iphdr) > data_end)
		test_fatal("l3 header out of bounds");
	assert(l3->protocol == IPPROTO_TCP);

	stamp = map_lookup_elem(&cilium_scale_to_zero, &skey);
	assert(stamp);
	assert(*stamp != 0);

	rec = map_lookup_elem(&signal_record_map, &zero);
	assert(rec);
	assert(rec->count == 1);
	assert(rec->signal_nr == SIGNAL_SCALE_FROM_ZERO);
	assert(rec->id == __bpf_ntohs(TRACKED_REVNAT));
	assert(rec->ipv6 == 0);

	test_finish();
}

PKTGEN("tc", "tc_lb_scale_to_zero_ratelimited")
int ratelimited_pktgen(struct __ctx_buff *ctx)
{
	return build_packet(ctx, RATELIMITED_IP);
}

SETUP("tc", "tc_lb_scale_to_zero_ratelimited")
int ratelimited_setup(struct __ctx_buff *ctx)
{
	__u64 stamp = ktime_get_ns();
	__u32 zero = 0;

	reset_signal_record();
	map_update_elem(&saved_stamp_map, &zero, &stamp, BPF_ANY);
	lb_v4_add_service(RATELIMITED_IP, tcp_svc_one, IPPROTO_TCP, 0, RATELIMITED_REVNAT);
	lb_track_scale_to_zero(RATELIMITED_REVNAT, false, stamp);
	policy_add_egress_allow_all_entry();

	return pod_send_packet(ctx);
}

CHECK("tc", "tc_lb_scale_to_zero_ratelimited")
int ratelimited_check(const struct __ctx_buff *ctx)
{
	struct scale_to_zero_key skey = {
		.id = __bpf_ntohs(RATELIMITED_REVNAT),
		.ipv6 = 0,
	};
	__u32 zero = 0;
	struct recorded_signal *rec;
	__u32 *status_code;
	__u64 *stamp, *saved;
	void *data_end;
	void *data;

	test_init();

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	assert(*status_code == TC_ACT_SHOT);

	stamp = map_lookup_elem(&cilium_scale_to_zero, &skey);
	saved = map_lookup_elem(&saved_stamp_map, &zero);
	assert(stamp && saved);
	assert(*stamp == *saved);

	rec = map_lookup_elem(&signal_record_map, &zero);
	assert(rec);
	assert(rec->count == 0);

	test_finish();
}

PKTGEN("tc", "tc_lb_scale_to_zero_untracked_skipped_under_full_socklb")
int untracked_pktgen(struct __ctx_buff *ctx)
{
	return build_packet(ctx, UNTRACKED_IP);
}

SETUP("tc", "tc_lb_scale_to_zero_untracked_skipped_under_full_socklb")
int untracked_setup(struct __ctx_buff *ctx)
{
	reset_signal_record();
	lb_v4_add_service(UNTRACKED_IP, tcp_svc_one, IPPROTO_TCP, 1, UNTRACKED_REVNAT);
	lb_v4_add_backend(UNTRACKED_IP, tcp_svc_one, 1, 125,
			  BACKEND_IP, BACKEND_PORT, IPPROTO_TCP, 0);
	policy_add_egress_allow_all_entry();

	return pod_send_packet(ctx);
}

/* Under full socket LB, non-tracked services must not be translated by per-packet LB
 * (preserving socket-LB skip_xlate / ExternalIP MITM mitigation).
 */
CHECK("tc", "tc_lb_scale_to_zero_untracked_skipped_under_full_socklb")
int untracked_check(const struct __ctx_buff *ctx)
{
	__u32 zero = 0;
	struct recorded_signal *rec;
	struct iphdr *l3;
	void *data_end;
	void *data;

	test_init();

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct iphdr) > data_end)
		test_fatal("l3 header out of bounds");

	/* Destination remains untranslated (not DNATed to BACKEND_IP). */
	assert(l3->daddr == UNTRACKED_IP);

	rec = map_lookup_elem(&signal_record_map, &zero);
	assert(rec);
	assert(rec->count == 0);

	test_finish();
}

PKTGEN("tc", "tc_lb_scale_to_zero_active_untouched")
int active_pktgen(struct __ctx_buff *ctx)
{
	return build_packet(ctx, ACTIVE_IP);
}

SETUP("tc", "tc_lb_scale_to_zero_active_untouched")
int active_setup(struct __ctx_buff *ctx)
{
	reset_signal_record();
	lb_v4_add_service(ACTIVE_IP, tcp_svc_one, IPPROTO_TCP, 1, ACTIVE_REVNAT);
	lb_v4_add_backend(ACTIVE_IP, tcp_svc_one, 1, 124,
			  BACKEND_IP, BACKEND_PORT, IPPROTO_TCP, 0);
	lb_track_scale_to_zero(ACTIVE_REVNAT, false, 0);

	ipcache_v4_add_entry(BACKEND_IP, 0, 112233, 0, 0);
	endpoint_v4_add_entry(BACKEND_IP, 0, 0, 0, 0, 0, NULL, NULL);
	policy_add_egress_allow_all_entry();

	return pod_send_packet(ctx);
}

/* Tracked services with active backends are DNATed (so held retransmits connect)
 * without emitting wake signals or touching last_wake.
 */
CHECK("tc", "tc_lb_scale_to_zero_active_untouched")
int active_check(const struct __ctx_buff *ctx)
{
	struct scale_to_zero_key skey = {
		.id = __bpf_ntohs(ACTIVE_REVNAT),
		.ipv6 = 0,
	};
	__u32 zero = 0;
	struct recorded_signal *rec;
	struct iphdr *l3;
	__u64 *stamp;
	void *data_end;
	void *data;

	test_init();

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct iphdr) > data_end)
		test_fatal("l3 header out of bounds");

	assert(l3->daddr == BACKEND_IP);

	stamp = map_lookup_elem(&cilium_scale_to_zero, &skey);
	assert(stamp);
	assert(*stamp == 0);

	rec = map_lookup_elem(&signal_record_map, &zero);
	assert(rec);
	assert(rec->count == 0);

	test_finish();
}
