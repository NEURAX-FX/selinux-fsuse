// SPDX-License-Identifier: GPL-2.0-only
#include <linux/audit.h>
#include <linux/ctype.h>
#include <linux/module.h>
#include <linux/overflow.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/utsname.h>
#include <linux/vmalloc.h>
#include <net/netlabel.h>
#include <generated/utsrelease.h>

#include "avc.h"
#include "avc_ss.h"
#include "ima.h"
#include "netlabel.h"
#include "xfrm.h"
#include "ss/services.h"

/* Fixed imports resolved by the target's BakaSU module loader. */
#define FSUSE_IMPORT(sym) extern typeof(sym) sym __weak
FSUSE_IMPORT(selinux_state);
FSUSE_IMPORT(avc_has_perm);
FSUSE_IMPORT(sidtab_search_entry_force);
FSUSE_IMPORT(ebitmap_cmp);
FSUSE_IMPORT(policydb_write);
FSUSE_IMPORT(ebitmap_cpy);
FSUSE_IMPORT(ebitmap_destroy);
FSUSE_IMPORT(avc_ss_reset);
FSUSE_IMPORT(selnl_notify_policyload);
FSUSE_IMPORT(selinux_status_update_policyload);

/* Address constants in data use ABS64, supported by the arm64 module loader.
 * READ_ONCE keeps Clang from rematerializing weak addresses through the GOT.
 */
static struct selinux_state * const state_ref = &selinux_state;
static const void * const required_functions[] __initconst = {
	avc_has_perm, sidtab_search_entry_force, ebitmap_cmp, policydb_write,
	ebitmap_cpy, ebitmap_destroy, avc_ss_reset, selnl_notify_policyload,
	selinux_status_update_policyload,
};

/* Measure the writer's output: the input length can be stale after KSU edits.
 * The bound is the existing one for type self-bits and the new MLS context.
 */
static int measure_policy(struct policydb *db, size_t fs_len)
{
	struct policy_file out;
	size_t capacity, extra;
	void *image;
	int ret;

	extra = 2 * DIV_ROUND_UP_ULL(db->p_cats.nprim, 64) * 12 +
		(size_t)db->p_types.nprim * 12 + 64 + fs_len;
	if (check_add_overflow(db->len, extra, &capacity))
		return -EOVERFLOW;
	image = vmalloc(capacity);
	if (!image)
		return -ENOMEM;
	out.data = image;
	out.len = capacity;
	ret = policydb_write(db, &out);
	if (!ret)
		db->len = capacity - out.len;
	vfree(image);
	return ret;
}

/* As in security_set_bools(), publish a new policy header under policy_mutex.
 * The new header takes ownership of the unchanged tables, SID table and map.
 * Prepending one owned node also leaves the old list valid for RCU readers.
 */
static int add_fsuse(struct selinux_state *state, struct selinux_policy *old,
		     const char *fs, const struct context *ctx)
{
	struct selinux_policy *new;
	struct ocontext *rule;
	u32 seqno;
	int ret = -ENOMEM;

	lockdep_assert_held(&state->policy_mutex);
	new = kmemdup(old, sizeof(*old), GFP_KERNEL);
	if (!new)
		return -ENOMEM;
	rule = kzalloc(sizeof(*rule), GFP_KERNEL);
	if (!rule)
		goto free_header;
	rule->u.name = kstrdup(fs, GFP_KERNEL);
	if (!rule->u.name)
		goto free_rule;
	ret = context_cpy(&rule->context[0], ctx);
	if (ret)
		goto free_name;
	rule->v.behavior = SECURITY_FS_USE_XATTR;
	rule->next = old->policydb.ocontexts[OCON_FSUSE];
	new->policydb.ocontexts[OCON_FSUSE] = rule;
	ret = measure_policy(&new->policydb, strlen(fs));
	if (ret) {
		context_destroy(&rule->context[0]);
		goto free_name;
	}

	seqno = ++new->latest_granting;
	rcu_assign_pointer(state->policy, new);
	synchronize_rcu();
	kfree(old);
	avc_ss_reset(state->avc, seqno);
	selnl_notify_policyload(seqno);
	selinux_status_update_policyload(state, seqno);
	selinux_netlbl_cache_invalidate();
	selinux_xfrm_notify_policyload();
	selinux_ima_measure_state_locked(state);
	audit_log(audit_context(), GFP_KERNEL, AUDIT_MAC_POLICY_LOAD,
		  "lsm=selinux op=fs_use_xattr fstype=%s res=1", fs);
	return 0;

free_name:
	kfree(rule->u.name);
free_rule:
	kfree(rule);
free_header:
	kfree(new);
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
	ret = add_fsuse(state, policy, fs, &entry->context);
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
