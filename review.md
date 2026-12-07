# `sudo-helper` Code Review & 修复记录

> 审阅与修复日期：2026-12-07

---

## 一、亮点与扎实的设计

1. **防 TOCTOU 首次部署流水线**（`internal/client/bootstrap.go:68-132`）
   - 每次上传生成独立随机临时路径 `/tmp/sudo-helper-server-<rand>.staging`，在 `/opt/sudo-helper/.deploy-lock` 原子创建锁目录后才注册 `EXIT` 清理 `trap`，避免并发部署误删持锁者目录。
   - 先用 `install -o root -g root` 拷贝进 root 私有锁目录，再执行 `sha256sum -c`，最后原子 `mv -f` 并直接运行 `sudo-helper-server install --up`，规避 `/tmp` 阶段被同账号进程掉包。

2. **Daemon 启动锁交接与进程校验**（`internal/server/daemon.go`, `internal/server/manifest.go`）
   - `StartDaemon` 将持有 `flock` 的目录 fd 通过 `ExtraFiles` 传递给 `__daemon` 子进程，子进程用 `os.SameFile` + `Flock` 校验锁句柄，消除并发 `up` 竞态。
   - `StopDaemon` 发送 `SIGTERM` 前先校验 `/proc/<pid>/exe` 指向已安装二进制。
   - `Uninstall` 先检查目录与清单属主为 `root`，再通过 `validateManifest` 白名单核对所有待删路径和 `RuntimeDir` 后才清理。

3. **macOS 原生审阅面板升级**（`native/darwin-touchid/main.m`, `internal/client/signer/signer_darwin.go`）
   - 从 `NSAlert` 升级为自定义 `CommandReviewPanel`（`NSPanel` + `NSGridView` + 只读可滚动代码卡片），支持中英文自动适配，默认焦点设为 `Cancel`（`initialFirstResponder` + `Esc`）。
   - 对命令参数中的不可打印/控制字符使用 `$'\x..'` 转义、对 `stdin` 预览做 UTF-8 边界安全截断（400 字节）。

4. **Skill 原子安装与安全规范**（`scripts/install-skill.sh`, `skills/sudo-helper/SKILL.md`）
   - `install-skill.sh` 通过 `.sudo-helper-install` 临时目录 Staging，并用 `cleanup()` trap 在异常退出时回滚旧版本。

---

## 二、已修复的问题

1. **【已修】区分 `ErrCancelled` 与一般签名失败的退出码**
   - `internal/client/ssh.go` (`RunOverStreams`)：仅在 `errors.Is(err, signer.ErrCancelled)` 时返回 `130`，其余签名错误（如缺 key、缺 helper、Keychain 失败）返回 `1`，避免被 Skill 误判为用户取消。
2. **【已修】`QueryRemoteStatus` 校对响应消息类型**
   - `internal/client/ssh.go` (`decodeStatusResponse`)：先解析 `protocol.Envelope`，识别 `TypeError` 并校验 `TypeStatusResp`，避免把服务端错误反序列化成零值状态输出。
3. **【已修】长耗时命令执行期间不触发 `--idle` 超时**
   - `internal/server/daemon.go` (`idleTracker` + `Handler.OnExecStart` / `OnExecEnd`)：统计活跃执行次数，执行过程中不触发 `idle_expired`，命令结束时刷新空闲计时。
4. **【已修】`connectCommand` 兼容非 POSIX 登录 Shell 并正确引号转义**
   - `internal/client/ssh.go` (`connectCommand`)：统一通过 `/bin/sh -c` 包裹，并对自定义 `--remote-bin` 使用 `shellSingleQuote`，兼容 `fish` / `csh` / `tcsh` 登录 Shell。
5. **【已修】边界安全与提示信息一致性**
   - `internal/server/manifest.go` (`Install`)：创建/设置 `/opt/sudo-helper/{,bin,etc,log}` 与 `audit.log` 权限前检查非 symlink。
   - `internal/client/bootstrap.go`：部署脚本改用 `${SUDO_USER:-}`，避免 `set -eu` 下因未设置 `SUDO_USER` 直接报 `unbound variable`。
   - `cmd/sudo-helper/main.go` (`setup`)：区分“本机尚无该 `key_id`”与“公钥不匹配”，补充 `--key-id` 排查提示。
   - `internal/client/signer/signer_darwin.go`：修正 `make build-darwin` 提示为 `make build-darwin-touchid`。

---

## 三、文档与测试补齐

- 移除冗余的 `DESIGN.md`，重排 `README.md` 首屏（新增 GitHub Badges 与快捷导航、将 `docs/architecture.svg` 提到 `Quick Start` 之前、同步更新 `CommandReviewPanel` 与通用 AI coding agents 描述）。
- 新增单元测试：
  - `internal/client/signer/signer_darwin_test.go`（`newDarwinReview` UTF-8 截断、控制字符转义、非空 `cwd` 契约）
  - `internal/client/ssh_test.go`（`connectCommand`、`decodeStatusResponse`、`RunOverStreams` 退出码）
  - `internal/client/bootstrap_test.go`（`parseProbeOutput`、`BundledServerBinary`、`SUDO_USER` guard）
  - `internal/server/lifecycle_test.go`（`TestIdleTrackerDoesNotExpireDuringActiveExec`）
