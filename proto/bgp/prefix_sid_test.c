#include "test/birdtest.h"

#include "nest/protocol.h"
#include "nest/route.h"
#include "lib/event.h"
#include "proto/bgp/bgp.h"

static int
t_prefix_sid_transpose(void)
{
  ip6_addr sid = IP6_NONE;

  bgp_prefix_sid_transpose(&sid, 0xabcde, 0, 20);
  bt_assert(ip6_equal(sid, ip6_build(0xabcde000, 0, 0, 0)));

  bgp_prefix_sid_transpose(&sid, 0x12345, 32, 20);
  bt_assert(ip6_equal(sid, ip6_build(0xabcde000, 0x12345000, 0, 0)));
  return 1;
}

static int
t_prefix_sid_l3(void)
{
  byte data[] = {
    5, 0, 34, 0,                    /* L3 Service TLV */
    1, 0, 30, 0,                    /* SID Information */
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3,
    0x80, 0, 0x12, 0,               /* Flags, End.DT6, reserved */
    1, 0, 6, 32, 16, 20, 60, 20, 48 /* SID Structure */
  };
  struct {
    struct adata ad;
    byte data[sizeof(data)];
  } ad = { .ad.length = sizeof(data) };
  eattr attr = {
    .id = EA_CODE(PROTOCOL_BGP, BA_PREFIX_SID),
    .type = EAF_TYPE_OPAQUE,
    .u.ptr = &ad.ad,
  };
  struct bgp_srv6_l3_service service;

  memcpy(ad.data, data, sizeof(data));
  bt_assert(bgp_prefix_sid_get_l3(&attr, &service));
  bt_assert(ip6_equal(service.sid, ip6_build(0x20010db8, 0x00000001, 0x00000002, 0x00000003)));
  bt_assert((service.flags == 0x80) && (service.behavior == BGP_SRV6_BEHAVIOR_END_DT6));
  bt_assert((service.locator_block_len == 32) && (service.locator_node_len == 16) &&
            (service.function_len == 20) && (service.argument_len == 60) &&
            (service.transposition_len == 20) && (service.transposition_offset == 48));

  data[2]++;
  memcpy(ad.data, data, sizeof(data));
  bt_assert(!bgp_prefix_sid_get_l3(&attr, &service));
  return 1;
}

int
main(int argc, char *argv[])
{
  bt_init(argc, argv);
  bt_test_suite(t_prefix_sid_transpose, "Transposing VPN labels into SRv6 SIDs");
  bt_test_suite(t_prefix_sid_l3, "Parsing SRv6 L3 Prefix-SID data");
  return bt_exit_value();
}