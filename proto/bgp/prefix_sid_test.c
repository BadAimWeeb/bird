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

int
main(int argc, char *argv[])
{
  bt_init(argc, argv);
  bt_test_suite(t_prefix_sid_transpose, "Transposing VPN labels into SRv6 SIDs");
  return bt_exit_value();
}