# selinux-fsuse

为 Android 上的 OpenZFS 等文件系统添加原生 SELinux `fs_use_xattr` 规则。目标环境为 AArch64 `6.1.115-android14-oki-xiaoxiaow` 和内建的 BakaSU `516d3e87`。模块依赖该目标内核的 SELinux 私有接口和结构布局，由 BakaSU 的 `ksud insmod` 解析所需符号。

## 构建

准备与运行内核匹配的已配置内核源码树，包括 `Module.symvers`、生成的内核头文件和 `scripts/selinux/genheaders/genheaders`。在本仓库运行：

```sh
make KDIR=/path/to/kernel-ksu
```

`KDIR` 默认为 `../kernel-ksu`，`ARCH` 默认为 `arm64`，`LLVM` 默认为 `1`。产物为仓库根目录的 `selinux_fsuse.ko`。使用 `make KDIR=/path/to/kernel-ksu clean` 清理构建产物。

## 在 post-fs-data 应用规则

将 `selinux_fsuse.ko` 与现有 KSU 模块的 `post-fs-data.sh` 放在同一目录。以下代码使用示例文件系统上下文 `u:object_r:labeledfs:s0`，部署时应选择目标策略中适用于该文件系统的上下文。

```sh
#!/system/bin/sh
MODDIR=${0%/*}
rule=/sys/module/selinux_fsuse/rule

if [ ! -e "$rule" ]; then
    /data/adb/ksud insmod "$MODDIR/selinux_fsuse.ko" || exit 1
fi
printf '%s\n' 'fs_use_xattr zfs u:object_r:labeledfs:s0' > "$rule" || exit 1
# 在此之后首次挂载目标 ZFS 数据集。
```

每次写入一条 `fs_use_xattr <filesystem> <context>`。模块要求已初始化的 SELinux 处于 Enforcing，调用方须通过 `security:load_policy` 权限检查。重复提交相同规则会成功，已有冲突规则会返回 `EEXIST`。

写入时复用现行策略的符号表和 SID 表，通过 RCU 发布新增的文件系统规则。临时序列化用于校准 `/sys/fs/selinux/policy` 的导出长度，缓冲区由 `vmalloc` 分配。

超级块在首次挂载时选定标签行为。规则中的上下文用于文件系统本身，单个 inode 的标签来自 `security.selinux` 扩展属性。规则随当前内存策略生效。若随后加载的完整策略省略了该规则，应在下次创建目标超级块之前重新提交。
