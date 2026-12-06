# SPDX-License-Identifier: GPL-2.0-only
obj-m := selinux_fsuse.o

ccflags-y += -I$(obj) -I$(srctree)/security/selinux -I$(srctree)/security/selinux/include
# Clang 23 diagnoses the target's typecheck() macro in <net/ip.h>.
CFLAGS_selinux_fsuse.o += $(call cc-option,-Wno-error=default-const-init-var-unsafe)

# Generate the SELinux class and permission numbers from the target tree.
targets += flask.h av_permissions.h
quiet_cmd_fsuse_headers = GEN     $(obj)/flask.h $(obj)/av_permissions.h
      cmd_fsuse_headers = $< $(obj)/flask.h $(obj)/av_permissions.h
$(obj)/flask.h $(obj)/av_permissions.h &: scripts/selinux/genheaders/genheaders FORCE
	$(call if_changed,fsuse_headers)
$(obj)/selinux_fsuse.o: $(obj)/flask.h $(obj)/av_permissions.h
