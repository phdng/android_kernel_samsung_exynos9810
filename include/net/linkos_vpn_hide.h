/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NET_LINKOS_VPN_HIDE_H
#define _NET_LINKOS_VPN_HIDE_H

#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/netdevice.h>
#include <linux/string.h>
#include <linux/uidgid.h>

static inline bool linkos_is_vpn_ifname(const char *name)
{
	if (!name || !name[0])
		return false;

	return strncmp(name, "tun", 3) == 0 ||
	       strncmp(name, "ppp", 3) == 0 ||
	       strncmp(name, "wg", 2) == 0 ||
	       strncmp(name, "ipsec", 5) == 0 ||
	       strncmp(name, "pptp", 4) == 0;
}

static inline bool linkos_should_hide_vpn_dev(const struct net_device *dev)
{
	uid_t uid;

	if (!dev || !linkos_is_vpn_ifname(dev->name))
		return false;

	/* Never hide from root, system daemons, netd, or CAP_NET_ADMIN callers. */
	uid = from_kuid_munged(current_user_ns(), current_uid());
	if (uid < 10000 || cap_raised(current_cred()->cap_effective, CAP_NET_ADMIN))
		return false;

	return true;
}

#endif /* _NET_LINKOS_VPN_HIDE_H */
