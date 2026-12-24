/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_LINKOS_FS_HIDE_H
#define _LINUX_LINKOS_FS_HIDE_H

#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <linux/string.h>
#include <linux/uidgid.h>

static inline bool linkos_is_user_app_fs(void)
{
	uid_t uid = from_kuid_munged(current_user_ns(), current_uid());
	if (uid < 10000)
		return false;
	if (cap_raised(current_cred()->cap_effective, CAP_SYS_ADMIN))
		return false;
	return true;
}

static inline bool linkos_is_dev_socket_dir(const struct dentry *dir)
{
	const struct dentry *gp;

	if (!dir || !dir->d_sb || dir->d_sb->s_magic != TMPFS_MAGIC)
		return false;
	if (dir->d_name.len != 6 || memcmp(dir->d_name.name, "socket", 6) != 0)
		return false;
	gp = READ_ONCE(dir->d_parent);
	if (!gp || gp == dir)
		return false;
	/* /dev is a tmpfs mountpoint, so its root dentry satisfies IS_ROOT(gp). */
	return gp == READ_ONCE(gp->d_parent);
}

static inline bool linkos_should_hide_adbd_entry(const struct dentry *parent,
						 const char *name, int len)
{
	if (likely(len != 4 || !name || name[0] != 'a'))
		return false;
	if (memcmp(name, "adbd", 4) != 0)
		return false;
	if (!linkos_is_dev_socket_dir(parent))
		return false;
	return linkos_is_user_app_fs();
}

#endif /* _LINUX_LINKOS_FS_HIDE_H */
