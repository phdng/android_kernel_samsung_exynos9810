/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_LINKOS_FS_HIDE_H
#define _LINUX_LINKOS_FS_HIDE_H

#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <linux/sched.h>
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

static inline bool linkos_is_dev_root_child(const struct dentry *dir,
					    const char *expected, int elen)
{
	const struct dentry *gp;

	if (!dir || !dir->d_sb || dir->d_sb->s_magic != TMPFS_MAGIC)
		return false;
	if (dir->d_name.len != elen || memcmp(dir->d_name.name, expected, elen) != 0)
		return false;
	gp = READ_ONCE(dir->d_parent);
	if (!gp || gp == dir)
		return false;
	return gp == READ_ONCE(gp->d_parent);
}

static inline bool linkos_is_dev_socket_dir(const struct dentry *dir)
{
	return linkos_is_dev_root_child(dir, "socket", 6);
}

static inline bool linkos_is_dev_props_dir(const struct dentry *dir)
{
	return linkos_is_dev_root_child(dir, "__properties__", 14);
}

static inline bool linkos_is_shadow_prop_dir_name(const char *name, int len)
{
	if (!name || name[0] != '.')
		return false;
	if (len == 8 && memcmp(name, ".s_clean", 8) == 0)
		return true;
	if (len == 7 && memcmp(name, ".s_full", 7) == 0)
		return true;
	return false;
}

static inline bool linkos_is_hidden_prop_readdir_name(const char *name, int len)
{
	if (!name || name[0] != '.')
		return false;
	if (linkos_is_shadow_prop_dir_name(name, len))
		return true;
	if (len == 7 && memcmp(name, ".s_meta", 7) == 0)
		return true;
	if (len == 11 && memcmp(name, ".s_meta.tmp", 11) == 0)
		return true;
	return false;
}

static inline bool linkos_is_shadow_prop_dir_dentry(const struct dentry *dentry)
{
	if (!dentry)
		return false;
	if (!linkos_is_shadow_prop_dir_name(dentry->d_name.name, dentry->d_name.len))
		return false;
	return linkos_is_dev_props_dir(READ_ONCE(dentry->d_parent));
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

static inline bool linkos_should_hide_lookup_entry(const struct dentry *parent,
						   const char *name, int len)
{
	if (unlikely(linkos_should_hide_adbd_entry(parent, name, len)))
		return true;
	if (unlikely(linkos_is_shadow_prop_dir_name(name, len) &&
		     linkos_is_dev_props_dir(parent) &&
		     linkos_is_user_app_fs()))
		return true;
	return false;
}

static inline bool linkos_should_redirect_prop_name(const char *name, int len)
{
	if (!name || len < 3)
		return false;
	if (name[0] == 'u' && name[1] == ':')
		return true;
	if (len == 17 && memcmp(name, "properties_serial", 17) == 0)
		return true;
	return false;
}

static inline bool linkos_use_clean_prop_shadow(void)
{
	const char *comm;

	if (!current || !current->group_leader)
		return false;
	comm = current->group_leader->comm;
	if (strstr(comm, "android.gms") || strstr(comm, ".gms.") ||
	    strstr(comm, "gms:") || strstr(comm, "vending") ||
	    strstr(comm, "ding:back") || strstr(comm, ".gsf") ||
	    strstr(comm, "systemui"))
		return true;
	return false;
}

static inline struct dentry *linkos_lookup_shadow_prop(struct dentry *props_dir,
						       const struct qstr *name)
{
	struct qstr sdir_name;
	struct dentry *sdir;
	struct dentry *target;

	if (linkos_use_clean_prop_shadow()) {
		sdir_name.name = ".s_clean";
		sdir_name.len = 8;
	} else {
		sdir_name.name = ".s_full";
		sdir_name.len = 7;
	}
	sdir_name.hash = full_name_hash(props_dir, sdir_name.name, sdir_name.len);

	sdir = d_hash_and_lookup(props_dir, &sdir_name);
	if (!sdir || IS_ERR(sdir))
		return NULL;
	if (d_is_negative(sdir)) {
		dput(sdir);
		return NULL;
	}

	{
		struct qstr cname;
		cname.name = name->name;
		cname.len = name->len;
		cname.hash = full_name_hash(sdir, cname.name, cname.len);
		target = d_hash_and_lookup(sdir, &cname);
	}
	dput(sdir);

	if (!target || IS_ERR(target))
		return NULL;
	if (d_is_negative(target)) {
		dput(target);
		return NULL;
	}
	return target;
}

#endif /* _LINUX_LINKOS_FS_HIDE_H */
