# SSH Guard

> 给 DeepSeek Harness 里的 AI agent 一把「有缰绳的 SSH」。
>
> 在会话输入框旁点一下，配置远端主机、用户、工作目录、容器和限制规则；守卫在每次远程操作前做策略判断，并拦截 agent 绕过守卫直连 SSH。

[English](README.en.md) · [规则语法](docs/RULES.md) · [安全模型](SECURITY.md) · [插件详情](docs/DETAIL.zh.md)

---

## 为什么不是另一个「远程开发」插件

开源社区已经有透明远程工作区方案，例如 [dsh-remote](https://github.com/ZeaoZhang/dsh-remote)、[dsh-remote-ssh](https://github.com/ZhangFengshun/dsh-remote-ssh) 和 [`dsh-permission-remote`](https://www.npmjs.com/package/dsh-permission-remote)：它们把标准 `bash` / `read` / `write` / `edit` 透明地跑到 SSH 主机上，重点在「像本地一样开发」。

SSH Guard 的重点相反：**不是让 agent 自由地远程开发，而是让远程开发这件事变得可授权、可解释、可拒绝。**

它的「灵魂」是四层行为约束：

1. **能力收窄**：远程操作不是任意 shell，而是 `ssh_exec`、`ssh_read_file`、`ssh_write_file`、`ssh_list_dir`、`ssh_status` 五个有语义的入口。
2. **策略引擎**：内置拒绝 → 会话规则（deny / ask / allow）→ 只读 / 严格模式 → 工作目录路径牢笼，逐层判断。
3. **绕过绊线**：保护开启时，agent 通过本地 `bash` / 终端执行 `ssh`、`scp`、`sftp`、`rsync`，或直连已配置容器，会被 hook 级拦截，要求走守卫工具。
4. **可追责**：每次受控操作进入会话审计环，策略文件带 HMAC 完整性校验；篡改时失败关闭，不静默降级。

## 功能

- **会话级配置按钮**：位于输入框工具栏左侧（`conversation.input.left`），每个会话独立保存。
- **保护开关**：一键开启/关闭当前会话的守卫；关闭后策略检查停用，但工具和审计仍可见。
- **目标配置**：主机/IP、端口、用户、远端工作目录、容器运行时（docker/podman）、容器名、可选私钥路径。
- **模式**：
  - 只读：禁止远程命令和写入，保留读取/列目录/状态。
  - 严格允许列表：命令和写入必须命中显式 `allow` 规则。
  - 平衡模式：内置拒绝 + 用户规则 + 工作目录牢笼。
- **用户规则**：`deny` / `ask` / `allow` × `exec` / `read` / `write` / `any`，正则匹配。
- **内置规则**：提权、删除根目录/家目录、磁盘格式化、关机、fork bomb、容器逃逸、二次 SSH、管道进 shell、读取私钥等。
- **容器约束**：所有命令和文件操作通过 `docker exec -i <container> sh -lc …` 或 `podman exec …`，工作目录固定在配置路径。
- **路径牢笼**：读写路径先做词法归一化，再在远端 `realpath -m` 解析符号链接，双重检查；系统目录和密钥目录不可写/不可读。
- **旁路拦截**：保护开启时，直接 SSH 类本地命令被工具 guard 拒绝；agent 不能自己改策略（配置只有 UI/HTTP 入口，没有 agent 工具）。
- **继承**：子 agent / fork 会话会自动继承父会话策略，避免子会话绕过同一套规则。
- **审计**：对话框显示最近 30 条受控操作；工具结果本身也在会话日志中。

## 安装

要求 DeepSeek Harness `0.2.3-alpha.2` 及以上、`0.3.0` 以下，Node.js 20+。远端建议 Linux；macOS 也可以，只要远端有 `sh`、`realpath` 和所选的容器 CLI。

```bash
git clone https://github.com/LeeonDaa/dsh-ssh-guard.git
```

在 DSH Web 的 **Plugins → Add plugin** 中选择本地目录，或由 agent 执行 `plugin_manager` 的 `install_bundle`，目标指向该目录。安装后打开任意会话，输入框工具栏左侧会出现盾牌按钮。

> 只支持密钥/SSH agent 认证。插件不会保存密码，也不提供交互式密码输入；这是为了避免在会话数据和浏览器中存放第二份凭据。

### 快速开始

1. 点击输入框左侧的 **SSH** 按钮。
2. 填写主机、用户、远端工作目录；需要时填写容器名和运行时。
3. 选择模式，按需写规则；点击 **Test connection** 验证。
4. 保持保护开启，点击 **Save policy**。
5. 在对话里让 agent 使用 `ssh_status`、`ssh_read_file`、`ssh_exec` 等工具；直接 `bash ssh ...` 会被拒绝。

## 工具

| 工具 | 用途 |
|---|---|
| `ssh_status` | 探测 SSH 连接、用户、主机、工作目录、内核和容器状态 |
| `ssh_read_file` | 读取工作目录内的文本文件指定行范围 |
| `ssh_write_file` | 写入/覆盖工作目录内的文件，可选创建父目录 |
| `ssh_list_dir` | 列出工作目录内的目录 |
| `ssh_exec` | 在工作目录或容器内执行一条命令，返回退出码、stdout、stderr |

只有当前会话（或继承的父会话）存在策略时，这些工具才会出现在模型工具列表中；只读会话不暴露 `ssh_exec` 和 `ssh_write_file`。

## 规则

规则编辑器每行一条：

```text
# kind action pattern
deny  any   (^|/)secret\.env$
allow exec  ^(pnpm|npm) (test|build|lint)$
ask   exec  ^git push\b
allow write ^src/
```

- `kind`：`deny`（直接拒绝）、`ask`（请求会话审批）、`allow`（放行；可覆盖内置确认规则，但不能覆盖内置拒绝）。
- `action`：`exec`、`read`、`write`、`any`。
- `pattern`：JavaScript 正则，匹配命令文本或路径；模式可以包含空格。
- 优先级：内置拒绝 > 用户 deny > 用户 ask > 用户 allow > 内置 ask > 模式默认。
- 路径牢笼独立于规则：越界写入即使命中 `ask` 也会被拒绝；`allow write` / `allow read` 可以显式放行工作目录外的路径，但 `/etc`、`/proc`、`/sys`、`/dev`、`/boot`、`/root` 的写入仍被内置规则拦截，密钥目录的读写都仍被拦截。

### `ask` 与批准策略

`ask` 规则会调用 DSH 的 `ctx.approval`。如果当前会话权限预设是「完全访问 / 从不询问」，审批服务会直接拒绝（fail closed）；此时请改用显式 `allow` 规则，或把该会话的批准策略切到 `ask`。

## 安全模型

- **这是 guardrail，不是沙箱**：远程进程仍以你的 SSH 用户身份运行。真正的隔离边界是容器、远端账户权限和网络策略。
- **命令写入检测是启发式的**：重定向、常见变更命令、`sh -c` / `eval` 会被扫描；`python -c`、`node -e`、heredoc 等解释器内部写入不可见。需要强隔离时请使用容器和受限账户。
- **路径牢笼**：文件工具会通过远端 `realpath -m` 解析符号链接；`ssh_exec` 内的写路径是词法扫描，符号链接逃逸需要容器/账户层兜底。
- **旁路拦截是工具层的**：它阻止 agent 通过 `bash` / `terminal_send` 直接调用 SSH 客户端；不阻止其他插件、已存在的操作系统会话或用户手动操作。
- **策略文件防篡改不是防删除**：`sessions.json` 使用 `vault.key` 做 HMAC；被修改会拒绝加载并按失败关闭处理，但同一 OS 账户仍可删除文件。删除后策略为空、工具不可用。
- **审计环是内存数据**：重启后对话框中的最近操作清空；模型可见的工具结果仍在会话日志里。
- **不保存密码**：只支持 SSH agent / 密钥文件。

## 开发

仓库没有运行时依赖，Host 和 Client 都是普通 ESM JavaScript。

```bash
npm run check   # 语法检查
npm test        # node --test，57+ 项单元/集成测试
```

测试使用一个伪造的 `ssh` 可执行文件执行远端命令，因此不需要真实 SSH 服务器；覆盖策略、路径牢笼、HMAC 存储、HTTP 路由、工具执行、旁路拦截和 Client 注册。

## 目录

```text
index.js             Host 插件入口
client.js            Client 按钮和配置对话框
lib/config.js        配置校验
lib/policy.js        策略引擎和命令写入扫描
lib/ssh.js           OpenSSH 传输、命令拼装、路径解析
lib/store.js         HMAC 策略库和审计环
lib/tools.js         五个 agent 工具
lib/routes.js        /ssh-guard HTTP 路由
lib/bypass.js        绕过绊线
lib/prompt.js        模型可见的策略说明
locale/              插件管理器标题/描述
docs/                详情页和规则说明
test/                node:test 测试
```

## License

MIT © 2026 LeeonDaa
