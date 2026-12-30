// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

#define ENABLE_IPV6		1

#define CLIENT_PORT		tcp_src_one
#define TRACKED_REVNAT		__bpf_htons(0x1234)
#define UNTRACKED_REVNAT	__bpf_htons(2)

static volatile const __u8 *client_mac = mac_one;
static volatile const __u8 *lb_mac = mac_two;

#undef ctx_event_output
#define ctx_event_output test_ctx_event_output
static __always_inline long
test_ctx_event_output(const struct __ctx_buff *ctx __maybe_unused, void *map __maybe_unused,
		      __u64 flags __maybe_unused, void *data __maybe_unused,
		      __u64 size __maybe_unused)
{
	return 0;
}

#include "lib/bpf_lxc.h"

ASSIGN_CONFIG(bool, enable_scale_to_zero, true)
ASSIGN_CONFIG(bool, enable_service_no_backend_response, true)
ASSIGN_CONFIG(bool, enable_no_service_endpoints_routable, true)

#include "lib/lb.h"
#include "lib/policy.h"

static __always_inline int build_packet(struct __ctx_buff *ctx, const __u8 *svc_ip)
{
	struct pktgen builder;
	struct tcphdr *l4;
	void *data;

	pktgen__init(&builder, ctx);

	l4 = pktgen__push_ipv6_tcp_packet(&builder,
					  (__u8 *)client_mac, (__u8 *)lb_mac,
					  (__u8 *)v6_pod_one, (__u8 *)svc_ip,
					  CLIENT_PORT, tcp_svc_one);
	if (!l4)
		return TEST_ERROR;

	data = pktgen__push_data(&builder, default_data, sizeof(default_data));
	if (!data)
		return TEST_ERROR;

	pktgen__finish(&builder);
	return 0;
}

PKTGEN("tc", "tc_lb_scale_to_zero6_hold")
int hold_pktgen(struct __ctx_buff *ctx)
{
	return build_packet(ctx, (const __u8 *)v6_svc_one);
}

SETUP("tc", "tc_lb_scale_to_zero6_hold")
int hold_setup(struct __ctx_buff *ctx)
{
	lb_v6_add_service((const union v6addr *)v6_svc_one, tcp_svc_one,
			  IPPROTO_TCP, 0, TRACKED_REVNAT);
	lb_track_scale_to_zero(TRACKED_REVNAT, true, 0);
	policy_add_egress_allow_all_entry();

	return pod_send_packet(ctx);
}

CHECK("tc", "tc_lb_scale_to_zero6_hold")
int hold_check(const struct __ctx_buff *ctx)
{
	struct metrics_key mkey = {
		.reason = -DROP_SERVICE_SCALED_TO_ZERO,
		.dir = METRIC_EGRESS,
	};
	struct scale_to_zero_key skey = {
		.id = __bpf_ntohs(TRACKED_REVNAT),
		.ipv6 = 1,
	};
	__u32 *status_code;
	struct ipv6hdr *l3;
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
	if ((void *)l3 + sizeof(struct ipv6hdr) > data_end)
		test_fatal("l3 header out of bounds");
	assert(l3->nexthdr == IPPROTO_TCP);

	stamp = map_lookup_elem(&cilium_scale_to_zero, &skey);
	assert(stamp);
	assert(*stamp != 0);

	test_finish();
}

PKTGEN("tc", "tc_lb_scale_to_zero6_untracked")
int untracked_pktgen(struct __ctx_buff *ctx)
{
	return build_packet(ctx, (const __u8 *)v6_svc_two);
}

SETUP("tc", "tc_lb_scale_to_zero6_untracked")
int untracked_setup(struct __ctx_buff *ctx)
{
	lb_v6_add_service((const union v6addr *)v6_svc_two, tcp_svc_one,
			  IPPROTO_TCP, 0, UNTRACKED_REVNAT);
	/* Track same ID in IPv4 only to verify IPv6 does not match it. */
	lb_track_scale_to_zero(UNTRACKED_REVNAT, false, 0);
	policy_add_egress_allow_all_entry();

	return pod_send_packet(ctx);
}

CHECK("tc", "tc_lb_scale_to_zero6_untracked")
int untracked_check(const struct __ctx_buff *ctx)
{
	__u32 *status_code;
	struct ipv6hdr *l3;
	void *data_end;
	void *data;

	test_init();

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	assert(*status_code == CTX_ACT_REDIRECT);

	l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(struct ipv6hdr) > data_end)
		test_fatal("l3 header out of bounds");
	assert(l3->nexthdr == IPPROTO_ICMPV6);

	test_finish();
}
