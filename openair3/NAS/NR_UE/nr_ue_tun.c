/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "nr_ue_tun.h"
#include <unistd.h>
#include "common/utils/assertions.h"
#include "common/utils/tuntap_if.h"

void nr_ue_tun_store_qfi(nas_ue_pdu_tun_t *t, uint8_t qfi)
{
  DevAssert(t != NULL);
  t->qfi = qfi;
}

bool nr_ue_tun_create_ip_if(nas_ue_pdu_tun_t *t, const char *ipv4, const char *ipv6, int ue_id, int pdu_session_id)
{
  DevAssert(t != NULL);
  const bool create = t->sock < 0;
  if (!create && !ipv4)
    return true;

  if (create) {
    t->sock = tuntap_alloc(IFF_TUN, t->ifname);
    if (t->sock < 0)
      return false;
  }

  // RRC retains the descriptor across recovery. Refresh IPv4 without changing IPv6.
  if (!tun_config(t->ifname, ipv4, create ? ipv6 : NULL))
    goto failure;
  if (ipv4) {
    if (t->ipv4_route_cleanup_pending && t->ipv4_route_pdu_id != pdu_session_id) {
      nr_ue_tun_cleanup_ipv4_route(t, ue_id);
      if (t->ipv4_route_cleanup_pending)
        goto failure;
    }
    // Preserve setup's table selector, including -1 for the default interface.
    t->ipv4_route_pdu_id = pdu_session_id;
    t->ipv4_route_cleanup_pending = true;
    if (!remove_ue_ipv4_rules(ue_id, pdu_session_id) || !setup_ue_ipv4_route(t->ifname, ue_id, pdu_session_id, ipv4))
      goto failure;
  }
  return true;

failure:
  // A retained descriptor may still belong to an RRC reader.
  if (create) {
    close(t->sock);
    t->sock = -1;
  }
  return false;
}

void nr_ue_tun_create_eth_if(nas_ue_pdu_tun_t *t)
{
  DevAssert(t != NULL);
  if (t->sock >= 0)
    return;

  t->sock = tuntap_alloc(IFF_TAP, t->ifname);
  tap_config(t->ifname);
}

void nr_ue_tun_cleanup_ipv4_route(nas_ue_pdu_tun_t *t, int ue_id)
{
  if (t->ipv4_route_cleanup_pending && remove_ue_ipv4_route(ue_id, t->ipv4_route_pdu_id))
    t->ipv4_route_cleanup_pending = false;
}
