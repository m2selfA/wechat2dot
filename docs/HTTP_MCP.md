# 原生 HTTP MCP

原生 worker 可在**同一进程**里提供 MCP Streamable HTTP endpoint；不会启动第二个微信收信服务或单独的 Dot client。功能默认关闭，只有已绑定的原生 worker 启动后才会监听。

## 启用本机访问

```sh
wechat2dot mcp enable
wechat2dot mcp status
```

默认监听 `127.0.0.1:8765/mcp/`。Loopback 可免 Bearer key；这只是网络范围限制，同机其他进程也可能访问。任何配置更改都需要重启正在运行的原生 worker 才生效。

## 远程访问

先生成并保存随机 Bearer key：

```sh
wechat2dot mcp-key
```

命令输出 key 一次；只复制到受信任的 MCP client secret store，不要贴入日志、工单或聊天记录。Key 保存到原有 owner-private `config.toml`，通过 atomic config writer 更新。轮换同样运行 `wechat2dot mcp-key`；撤销先停用或改回 loopback，再运行 `wechat2dot mcp-key --revoke`。**Key 更新需重启 worker，旧进程会继续使用内存中的旧 key。**

然后显式绑定非 loopback IP，例如：

```sh
wechat2dot mcp enable --host 0.0.0.0 --port 8765 --allow-host agent.example.net
```

使用 `0.0.0.0` 时，`--allow-host` 显式列出 client 访问用的 DNS 名称（可重复指定）；不使用 DNS 名称时可直接绑定服务器指定 IP，并用相同 IP 访问。wildcard host 不被接受。非 loopback 启动没有有效 key 会 fail closed。`mcp disable` 只更新配置，不会替你停止或重启当前 worker。不要把 key 放进 URL、shell command line、access log 或源代码。

当前 MCP server 原生提供 HTTP，不提供 TLS 终止。远程使用必须放在 HTTPS reverse proxy / VPN / 等效受信任加密通道后；Bearer key 本身不加密传输。若使用 reverse proxy，确保它只把受保护的流量转发到该 endpoint，且 Host 通过 SDK 的 DNS-rebinding 检查。SDK Host 检查只允许绑定 IP 与 `--allow-host` 列表，拒绝其它 Host；带有未配置 Origin 的 browser 请求也会被拒绝。请求体上限为 1 MiB、stateful MCP session 上限为 64。另按 socket peer 做 token-bucket 限流（60 请求 burst，之后每秒恢复 1 个 token），不信任 `X-Forwarded-For`；若全体远程请求经同一个 reverse proxy 转发，server 看到的是 proxy peer，限流会成为共享池，需在 proxy 层补充 client-aware 限制。

## 暴露的工具

- `submit_dot_task(task_key, text)`：向现有绑定的主 Dot 提交文本；相同 key 与相同正文重试不重复发送。相同 key 搭配不同正文返回冲突。返回 `sent` 只表示 Dot 接受了发送请求，不代表任务完成。
- `get_dot_task(task_id)`：读取持久化状态。只有看到 Dot 成员发送、且明确 `reply_to.message_id` 指向提交消息的房间消息，才标为 `completed` 并返回回复。若 Dot 没有提供这种显式 reply link，状态会保持 `sent`；不会用“最近一条消息”猜测任务归属。发送结果未知时保留为 `uncertain`，不会自动重放。
- `get_wechat_status()`：返回 owner binding/worker 的简化健康信息，不返回登录凭据或 Bearer key。

当前无通用 room 参数、无任意收件人、无 Events 和无多租户权限模型。一个 Bearer key 的权限等同于可调用这三个已发布工具的共享身份；不要把它交给不可信 agent。任务正文和回复属于现有私有状态/消息数据，请按同等敏感级别管理。

## 边界与排障

- `wechat2dot mcp status` 只显示配置开关、IP、端口、Host allowlist 和认证模式，不显示 key；它不探测端口，不能证明 listener 正在运行或网络可达。
- 配置有误时检查 `config.toml`；不要通过移除 Bearer middleware 绕过拒绝。
- `get_dot_task` 只检索最新 100 条 room messages 来恢复未确认发送或找显式回复 link；更旧的结果可能仍显示 `sent/uncertain`，目前不做无限历史扫描。持久幂等任务表最多 4096 条；达到上限后停止接受新任务，必须先做有审计的维护设计，不会自动删历史 key。
- 本地 fixture/unit tests 验证的是配置、MCP wire allowlist 与关联规则，不证明真实 Dot 一定会以 `reply_to` 形式响应，也不构成真实外部网络/TLS acceptance。首次 live 任务应低风险、单次发送，并由操作人核对 Dot 和微信两侧实际状态。
- 本 feature 不会自动启用或重启已有服务；实际 listener、client authentication 和 live task acceptance 需要在后续部署/验收阶段单独进行。
