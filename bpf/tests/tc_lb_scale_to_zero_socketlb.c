// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/unspec.h>
#include "common.h"
#include "pktgen.h"

#define TEST_BPF_SOCK		1
#define ENABLE_IPV6		1

#define HOST_NETNS_COOKIE	42
#define POD_NETNS_COOKIE	100

#define get_netns_cookie(ctx) test_get_netns_cookie(ctx)
static __always_inline int
test_get_netns_cookie(__maybe_unused const struct bpf_sock_addr *addr)
{
	struct bpf_sock *sk;

	if (!addr)
		return HOST_NETNS_COOKIE;

	sk = addr->sk;
	if (!sk)
		return HOST_NETNS_COOKIE;

	if (sk->src_ip4 == v4_pod_one)
		return POD_NETNS_COOKIE;

	return HOST_NETNS_COOKIE;
}

#include "bpf_sock.c"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(bool, enable_lrp, true)
ASSIGN_CONFIG(bool, enable_scale_to_zero, true)
ASSIGN_CONFIG(bool, enable_no_service_endpoints_routable, true)
ASSIGN_CONFIG(__u64, host_netns_cookie, HOST_NETNS_COOKIE)

#include "lib/lb.h"

CHECK("xdp", "sock4_scale_to_zero_punt")
int test_sock4_scale_to_zero_punt(__maybe_unused struct xdp_md *ctx)
{
	__u16 tracked_revnat = __bpf_htons(1);
	__u16 active_revnat = __bpf_htons(3);
	struct bpf_sock pod_sk = { .src_ip4 = v4_pod_one };
	struct bpf_sock_addr addr = {
		.user_port = tcp_svc_one,
		.protocol = IPPROTO_TCP,
	};
	int ret;

	test_init();

	lb_v4_add_service(v4_svc_one, tcp_svc_one, IPPROTO_TCP, 0, tracked_revnat);
	lb_v4_add_service(v4_svc_one, tcp_svc_one, IPPROTO_UDP, 0, tracked_revnat);
	lb_track_scale_to_zero(tracked_revnat, false, 0);

	lb_v4_add_service(v4_svc_three, tcp_svc_one, IPPROTO_TCP, 1, active_revnat);
	lb_v4_add_backend(v4_svc_three, tcp_svc_one, 1, 124,
			  v4_pod_two, __bpf_htons(8080), IPPROTO_TCP, 0);
	lb_track_scale_to_zero(active_revnat, false, 0);

	TEST("pod connect to tracked zero-backend service punts to per-packet LB", {
		addr.user_ip4 = v4_svc_one;
		addr.protocol = IPPROTO_TCP;
		addr.sk = &pod_sk;
		ret = __sock4_xlate_fwd(&addr, &addr, false, true);
		assert(ret == -ENXIO);
		assert(addr.user_ip4 == v4_svc_one);
	});

	TEST("pod UDP sendmsg to tracked zero-backend service punts to per-packet LB", {
		addr.user_ip4 = v4_svc_one;
		addr.protocol = IPPROTO_UDP;
		addr.sk = &pod_sk;
		ret = __sock4_xlate_fwd(&addr, &addr, true, false);
		assert(ret == -ENXIO);
	});

	TEST("pod connect to tracked service with backend translates normally", {
		addr.user_ip4 = v4_svc_three;
		addr.protocol = IPPROTO_TCP;
		addr.sk = &pod_sk;
		ret = __sock4_xlate_fwd(&addr, &addr, false, true);
		assert(ret == 0);
		assert(addr.user_ip4 == v4_pod_two);
	});

	test_finish();
}

CHECK("xdp", "sock4_scale_to_zero_reject")
int test_sock4_scale_to_zero_reject(__maybe_unused struct xdp_md *ctx)
{
	__u16 tracked_revnat = __bpf_htons(1);
	__u16 untracked_revnat = __bpf_htons(2);
	__u16 lrp_revnat = __bpf_htons(4);
	struct bpf_sock pod_sk = { .src_ip4 = v4_pod_one };
	struct bpf_sock host_sk = { .src_ip4 = v4_node_one };
	struct bpf_sock_addr addr = {
		.user_port = tcp_svc_one,
		.protocol = IPPROTO_TCP,
	};
	int ret;

	test_init();

	lb_v4_add_service(v4_svc_one, tcp_svc_one, IPPROTO_TCP, 0, tracked_revnat);
	lb_track_scale_to_zero(tracked_revnat, false, 0);

	lb_v4_add_service(v4_svc_two, tcp_svc_one, IPPROTO_TCP, 0, untracked_revnat);
	/* Track same ID in IPv6 only to confirm IPv4 does not match it. */
	lb_track_scale_to_zero(untracked_revnat, true, 0);

	lb_v4_add_service_with_flags(v4_ext_one, tcp_svc_one, IPPROTO_TCP, 0, lrp_revnat,
				     SVC_FLAG_ROUTABLE, SVC_FLAG_LOCALREDIRECT);
	lb_track_scale_to_zero(lrp_revnat, false, 0);

	TEST("host connect to tracked zero-backend service rejects immediately", {
		addr.user_ip4 = v4_svc_one;
		addr.sk = &host_sk;
		ret = __sock4_xlate_fwd(&addr, &addr, false, true);
		assert(ret == -EHOSTUNREACH);
	});

	TEST("pod connect to untracked (or wrong-family) zero-backend service rejects", {
		addr.user_ip4 = v4_svc_two;
		addr.sk = &pod_sk;
		ret = __sock4_xlate_fwd(&addr, &addr, false, true);
		assert(ret == -EHOSTUNREACH);
	});

	TEST("pod connect to zero-backend LocalRedirect service still rejects", {
		addr.user_ip4 = v4_ext_one;
		addr.sk = &pod_sk;
		ret = __sock4_xlate_fwd(&addr, &addr, false, true);
		assert(ret == -EHOSTUNREACH);
	});

	test_finish();
}

CHECK("xdp", "sock6_scale_to_zero")
int test_sock6_scale_to_zero(__maybe_unused struct xdp_md *ctx)
{
	__u16 tracked_revnat = __bpf_htons(11);
	__u16 untracked_revnat = __bpf_htons(12);
	struct bpf_sock pod_sk = { .src_ip4 = v4_pod_one };
	struct bpf_sock host_sk = { .src_ip4 = v4_node_one };
	struct bpf_sock_addr addr = {
		.user_port = tcp_svc_one,
		.protocol = IPPROTO_TCP,
	};
	int ret;

	test_init();

	lb_v6_add_service((const union v6addr *)v6_svc_one, tcp_svc_one,
			  IPPROTO_TCP, 0, tracked_revnat);
	lb_track_scale_to_zero(tracked_revnat, true, 0);

	lb_v6_add_service((const union v6addr *)v6_svc_two, tcp_svc_one,
			  IPPROTO_TCP, 0, untracked_revnat);

	TEST("pod connect6 to tracked zero-backend service punts to per-packet LB", {
		memcpy(addr.user_ip6, (const void *)v6_svc_one, sizeof(addr.user_ip6));
		addr.sk = &pod_sk;
		ret = __sock6_xlate_fwd(&addr, false, true);
		assert(ret == -ENXIO);
	});

	TEST("host connect6 to tracked zero-backend service rejects immediately", {
		memcpy(addr.user_ip6, (const void *)v6_svc_one, sizeof(addr.user_ip6));
		addr.sk = &host_sk;
		ret = __sock6_xlate_fwd(&addr, false, true);
		assert(ret == -EHOSTUNREACH);
	});

	TEST("pod connect6 to untracked zero-backend service rejects immediately", {
		memcpy(addr.user_ip6, (const void *)v6_svc_two, sizeof(addr.user_ip6));
		addr.sk = &pod_sk;
		ret = __sock6_xlate_fwd(&addr, false, true);
		assert(ret == -EHOSTUNREACH);
	});

	TEST("v4-in-v6 pod connect to tracked v4 zero-backend service punts", {
		addr.user_ip6[0] = 0;
		addr.user_ip6[1] = 0;
		addr.user_ip6[2] = __bpf_htonl(0x0000ffff);
		addr.user_ip6[3] = v4_svc_one;
		addr.sk = &pod_sk;
		ret = __sock6_xlate_fwd(&addr, false, true);
		assert(ret == -ENXIO);
	});

	test_finish();
}
