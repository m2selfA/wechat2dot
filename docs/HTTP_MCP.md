# 原生 HTTP MCP

原生 worker 可在**同一进程**里提供 MCP Streamable HTTP endpoint；不会启动第二个微信收信服务或单独的 Dot client。功能默认关闭，只有已绑定的原生 worker 启动后才会监听。

## 启用本机访问

```sh
wechat2dot mcp enable
wechat2dot mcp status
```

默认监听 `127.0.0.1:8765/mcp/`。Loopback 可免 Bearer key；这只是网络范围限制，同机其他进程也可能访问。任何配置更改都需要重启正在运行的原生 worker 才生效。

## 内网 HTTPS 访问

先在 owner-private 数据目录创建 TLS cert/key；证书 SAN 必须包含客户端实际使用的 IP 或 DNS 名。自签证书可用于内网，但每个 MCP client 必须信任该证书/CA。证书与私钥都必须是 owner-owned、无 group/world 权限的绝对路径；私钥不要复制进仓库或日志。

再生成并保存随机 Bearer key：

```sh
wechat2dot mcp-key
```

命令只显示 key 一次；仅放入受信任的 MCP client secret store，不要贴入日志、工单或聊天记录。Key 保存到原有 owner-private `config.toml`。轮换同样运行 `wechat2dot mcp-key`；撤销需先停用或回到 loopback，再运行 `wechat2dot mcp-key --revoke`。Key 更新需重启 worker，旧进程会继续使用内存中的旧 key。

直接在指定内网 IP 启用 HTTPS，例如：

```sh
wechat2dot mcp enable --host 192.168.1.20 --port 8765 \\
  --tls-cert /home/user/.local/share/wechat2dot/mcp-server.crt \\
  --tls-key /home/user/.local/share/wechat2dot/mcp-server.key
```

非 loopback listener 同时强制有效 Bearer key 和 TLS cert/key；缺少任一项或 PEM pair 不匹配、权限过宽时 fail closed。可精确绑定一个内网 IP，避免 `0.0.0.0` 扩大监听范围；若用额外 DNS Host，需重复给出 `--allow-host`。访问 URL 为 `https://<绑定IP或允许的DNS名>:8765/mcp/`。`mcp status` 只报告 `tls_enabled`，不显示文件路径或 key。`mcp disable` 只更新配置，不会替你停止或重启当前 worker。不要把 key 放进 URL、shell command line、access log 或源代码。

Streamable HTTP 仍只有一个 `/mcp/` endpoint，SDK Host/DNS-rebinding 检查只允许绑定 IP 与 `--allow-host` 列表。请求体上限 1 MiB、stateful session 上限 64；按 socket peer 做 token-bucket 限流（60 请求 burst，之后每秒恢复 1 个 token），不信任 `X-Forwarded-For`。Listener 直接使用 Uvicorn TLS，不要求另外启动 reverse proxy。

## Pi 通过 HTTPS 连接

在用户级 `~/.pi/agent/mcp.json` 的 `mcpServers` 下合并 `dot` 条目，保留其他服务。将示例域名换成证书 SAN 和服务端 Host 列表都允许的地址。只在受信任的客户端环境设置 `WECHAT2DOT_MCP_BEARER_TOKEN`，不要把真实密钥写进 JSON。

```json
{
  "mcpServers": {
    "dot": {
      "url": "https://dot.example.org:8765/mcp/",
      "headers": { "Authorization": "Bearer ${WECHAT2DOT_MCP_BEARER_TOKEN}" },
      "exposure": "deferred"
    }
  }
}
```

使用自签证书时，先通过可信渠道核对证书指纹，再将 `NODE_EXTRA_CA_CERTS` 指向包含该公开证书的 PEM 文件。若已有 CA 集合，请保留原有证书。这个设置影响整个 Node 进程，不只影响 `dot`。

- **证书错误**（如 `DEPTH_ZERO_SELF_SIGNED_CERT`）：Pi 1.12.0 的 HTTP 连接不读取条目内的 `env`，该字段仅用于 stdio 子进程。Node 在启动时加载额外 CA。更新用户环境后，从已刷新环境的终端重新启动 Pi；仅执行 `/reload` 不会让 Node 重读证书。不要关闭 TLS 校验。
- **HTTP 401**：已收到 HTTP 响应。检查启动 Pi 的终端是否继承了 Bearer 变量，以及服务端是否轮换过密钥。不要在终端输出密钥。
- **只读验收**：在 Pi 的 `/mcp` 中检查 `dot` 的连接与工具列表，再调用 `get_wechat_status()`。这不提交任务，也不证明微信手机端已收到回复。

## 暴露的工具

- `submit_dot_task(task_key, text)`：向现有绑定的主 Dot 提交文本；相同 key 与相同正文重试不重复发送。相同 key 搭配不同正文返回冲突。返回 `sent` 只表示 Dot 接受了发送请求，不代表任务完成。
- `get_dot_task(task_id)`：读取持久化状态。只有看到 Dot 成员发送、且明确 `reply_to.message_id` 指向提交消息的房间消息，才标为 `completed` 并返回回复。若 Dot 没有提供这种显式 reply link，状态会保持 `sent`；不会用“最近一条消息”猜测任务归属。发送结果未知时保留为 `uncertain`，不会自动重放。
- `get_wechat_status()`：返回 owner binding/worker 的简化健康信息，不返回登录凭据或 Bearer key。

当前无通用 room 参数、无任意收件人、无 Events 和无多租户权限模型。一个 Bearer key 的权限等同于可调用这三个已发布工具的共享身份；不要把它交给不可信 agent。任务正文和回复属于现有私有状态/消息数据，请按同等敏感级别管理。

## 边界与排障

- `wechat2dot mcp status` 只显示配置开关、IP、端口、Host allowlist、认证模式和 TLS enabled 状态，不显示 key 或证书路径；它不探测端口，不能证明 listener 正在运行或网络可达。
- 配置有误时检查 `config.toml`；不要通过移除 Bearer middleware 绕过拒绝。
- `get_dot_task` 只检索最新 100 条 room messages 来恢复未确认发送或找显式回复 link；更旧的结果可能仍显示 `sent/uncertain`，目前不做无限历史扫描。持久幂等任务表最多 4096 条；达到上限后停止接受新任务，必须先做有审计的维护设计，不会自动删历史 key。
- 本地 fixture/unit tests 验证配置、Bearer 拒绝、TLS handshake 与 MCP wire allowlist；不证明其它内网客户端的路由/证书信任配置，也不证明真实 Dot 一定会以 `reply_to` 形式响应。首次 live 任务应低风险、单次发送，并由操作人核对 Dot 和微信两侧实际状态。
- 本 feature 不会自动启用或重启已有服务；实际 listener、client authentication 和 live task acceptance 需要在后续部署/验收阶段单独进行。
