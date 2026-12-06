// SPDX-License-Identifier: GPL-2.0-only
#include <linux/audit.h>
#include <linux/ctype.h>
#include <linux/module.h>
#include <linux/overflow.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/utsname.h>
#include <linux/vmalloc.h>
#include <asm/unaligned.h>
#include <generated/utsrelease.h>

#include "avc.h"
#include "ss/services.h"

/* Fixed imports resolved by the target's BakaSU module loader. */
#define FSUSE_IMPORT(sym) extern typeof(sym) sym __weak
FSUSE_IMPORT(selinux_state);
FSUSE_IMPORT(avc_has_perm);
FSUSE_IMPORT(sidtab_search_entry_force);
FSUSE_IMPORT(ebitmap_cmp);
FSUSE_IMPORT(policydb_write);
FSUSE_IMPORT(security_load_policy);
FSUSE_IMPORT(selinux_policy_commit);

/* Address constants in data use ABS64, supported by the arm64 module loader.
 * READ_ONCE keeps Clang from rematerializing weak addresses through the GOT.
 */
static struct selinux_state * const state_ref = &selinux_state;
static const void * const required_functions[] __initconst = {
	avc_has_perm, sidtab_search_entry_force, ebitmap_cmp, policydb_write,
	security_load_policy, selinux_policy_commit,
};

/* Called under policy_mutex. The temporary list head and the borrowed
 * context exist only while encoding the policy. The native loader validates
 * and owns every object it publishes, including the new filesystem rule.
 */
static int load_fsuse(struct selinux_state *state, struct policydb *active,
		      char *fs, struct context *ctx)
{
	struct ocontext rule = {
		.u.name = fs,
		.v.behavior = SECURITY_FS_USE_XATTR,
		.context[0] = *ctx,
		.next = active->ocontexts[OCON_FSUSE],
	};
	struct selinux_load_state load = {};
	struct policy_file out;
	struct policydb *view;
	char *image;
	size_t capacity, length, extra;
	u32 flags;
	int ret;

	/* The writer uses a u32 start and u64 mask per nonempty category
	 * word. Allow both MLS levels and the type self-bits materialized
	 * by policydb_read(), as in BakaSU's ksu_dup_policydb().
	 */
	extra = 2 * DIV_ROUND_UP_ULL(active->p_cats.nprim, 64) * 12 +
		(size_t)active->p_types.nprim * 12 + 64 + strlen(fs);
	if (check_add_overflow(active->len, extra, &capacity))
		return -EOVERFLOW;
	view = kmemdup(active, sizeof(*view), GFP_KERNEL);
	if (!view)
		return -ENOMEM;
	image = kvmalloc(capacity, GFP_KERNEL);
	if (!image) {
		kfree(view);
		return -ENOMEM;
	}
	view->ocontexts[OCON_FSUSE] = &rule;
	out.data = image;
	out.len = capacity;
	ret = policydb_write(view, &out);
	kfree(view);
	if (ret)
		goto out_free;
	length = capacity - out.len;

	/* This Android writer omits the two downstream netlink flags. The
	 * config word follows magic, identifier size, identifier and version.
	 */
	{
		const size_t off = 3 * sizeof(__le32) + strlen(POLICYDB_STRING);

		if (length < off + sizeof(__le32)) {
			ret = -EINVAL;
			goto out_free;
		}
		flags = get_unaligned_le32(image + off);
		if (active->android_netlink_route)
			flags |= POLICYDB_CONFIG_ANDROID_NETLINK_ROUTE;
		if (active->android_netlink_getneigh)
			flags |= POLICYDB_CONFIG_ANDROID_NETLINK_GETNEIGH;
		put_unaligned_le32(flags, image + off);
	}

	ret = security_load_policy(state, image, length, &load);
	if (!ret) {
		/* Classes and booleans are identical, including their indexes. */
		selinux_policy_commit(state, &load);
		audit_log(audit_context(), GFP_KERNEL, AUDIT_MAC_POLICY_LOAD,
			  "lsm=selinux op=fs_use_xattr fstype=%s res=1", fs);
	}
out_free:
	kvfree(image);
	return ret;
}

static int add_rule(char *fs, const char *label)
{
	struct selinux_state *state = READ_ONCE(state_ref);
	struct selinux_policy *policy;
	struct sidtab_entry *entry;
	struct ocontext *rule;
	struct genfs *genfs;
	u32 caller, sid;
	int ret;

	mutex_lock(&state->policy_mutex);
	if (!selinux_initialized(state) || !enforcing_enabled(state)) {
		ret = -EACCES;
		goto unlock;
	}
	security_current_getsecid_subj(&caller);
	ret = avc_has_perm(state, caller, SECINITSID_SECURITY,
			   SECCLASS_SECURITY, SECURITY__LOAD_POLICY, NULL);
	if (ret)
		goto unlock;
	ret = security_secctx_to_secid(label, strlen(label), &sid);
	if (ret)
		goto unlock;
	policy = rcu_dereference_protected(state->policy,
					   lockdep_is_held(&state->policy_mutex));
	entry = sidtab_search_entry_force(policy->sidtab, sid);
	if (!entry || entry->sid != sid || entry->context.len) {
		ret = -EINVAL;
		goto unlock;
	}
	for (rule = policy->policydb.ocontexts[OCON_FSUSE]; rule; rule = rule->next) {
		if (strcmp(rule->u.name, fs))
			continue;
		ret = rule->v.behavior == SECURITY_FS_USE_XATTR &&
		      context_cmp(&rule->context[0], &entry->context) ? 0 : -EEXIST;
		goto unlock;
	}
	/* An xattr rule would take precedence over existing genfs labels. */
	for (genfs = policy->policydb.genfs; genfs; genfs = genfs->next) {
		if (!strcmp(genfs->fstype, fs)) {
			ret = -EEXIST;
			goto unlock;
		}
	}
	ret = load_fsuse(state, &policy->policydb, fs, &entry->context);
unlock:
	mutex_unlock(&state->policy_mutex);
	return ret;
}

static ssize_t rule_store(struct module_attribute *attr, struct module_kobject *mk,
			  const char *buf, size_t count)
{
	char **args, *p;
	int argc, ret = -EINVAL;

	if (memchr(buf, '\0', count))
		return -EINVAL;
	/* sysfs supplies a NUL-terminated buffer. */
	args = argv_split(GFP_KERNEL, buf, &argc);
	if (!args)
		return -ENOMEM;
	if (argc != 3 || strcmp(args[0], "fs_use_xattr"))
		goto out;
	for (p = args[1]; *p; p++) {
		if (!isalnum(*p) && *p != '_' && *p != '-')
			goto out;
	}
	p = args[2] + strlen(args[2]);
	if (p > args[2] && p[-1] == ';')
		*--p = '\0';
	if (p != args[2])
		ret = add_rule(args[1], args[2]);
out:
	argv_free(args);
	return ret ? ret : count;
}

static struct module_attribute rule_attr = __ATTR(rule, 0200, NULL, rule_store);

static int __init fsuse_init(void)
{
	size_t i;

	if (strcmp(init_utsname()->release, UTS_RELEASE))
		return -ENOEXEC;
	if (!READ_ONCE(state_ref))
		return -ENOENT;
	for (i = 0; i < ARRAY_SIZE(required_functions); i++) {
		if (!READ_ONCE(required_functions[i]))
			return -ENOENT;
	}
	return sysfs_create_file(&THIS_MODULE->mkobj.kobj, &rule_attr.attr);
}

static void __exit fsuse_exit(void)
{
	sysfs_remove_file(&THIS_MODULE->mkobj.kobj, &rule_attr.attr);
}

module_init(fsuse_init);
module_exit(fsuse_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Add native SELinux fs_use_xattr rules for newly mounted filesystems");
