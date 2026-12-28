# 部署示例：cloud 与 lan

两种场景均使用相同镜像，区别在 Docker 网络。每个目录均有 docker-compose.yml 和 .env.example；先复制为 .env 再部署。配置中不包含密码或 DNS Token。

| 场景 | 网络 | 反向代理里的 127.0.0.1 | 后端示例 |
| --- | --- | --- | --- |
| cloud | Linux host | 宿主机回环 | http://127.0.0.1:9000 |
| lan | 已有外部网络，独立 IP | 容器自己 | http://192.168.0.240:8080 |

cloud 不配置 ports；后台及内部进程直接占用宿主机端口，部署前停用冲突的旧 Caddy。lan 不配置 ports；使用设备可路由到的独立 IP。macvlan 常有宿主机到容器隔离限制，需要时在网络层单独配置。

## 启动

把所选目录的文件放到部署目录，例如 cloud 的 /data/caddy-ui，然后：


```bash
cp .env.example .env
# 编辑 .env，尤其是目录、访问名称以及 LAN 网络/IP
docker compose config -q
docker compose up -d
docker compose logs --tail 80 caddy-ui
```

CADDY_UI_TLS_HOST 可省略或留空，此时默认内部证书使用 localhost 和回环 IP；也可填写实际访问名称。此参数不是绑定地址，也不会自动申请公网证书。默认证书由持久化内部 CA 签发，首次浏览器会提示不信任。CA 公钥证书在 config/panel/root.crt，确认来源后可导入客户端信任；不要分享 root.key 或其他私钥。

## 首次配置与升级

新安装默认 HTTPS 8443。未提供初始化模式的已有部署会保留 HTTP 8888；这通过原管理员密码文件判断。显式设置 CADDY_UI_ADMIN_MODE 可以在第一次升级初始化面板配置时选择 HTTPS。已有 data/config 不要删除。

初始化环境变量只在 config/panel/access.json 不存在时读取，防止重建容器覆盖 UI 修改。后续在“系统设置 → 管理后台访问”切换模式、分别设置 HTTP/HTTPS 绑定 IP 和端口、填写访问名称、选择已有证书。没有引用证书则使用内部证书。

修改后端口/绑定立即应用；如原地址已关闭，使用新的入口重新登录。仅容器启动的初始化变量变化无需期望覆盖 UI 设置。保留 SSH 等管理渠道，网络不可达不等于服务未监听。

## 证书生命周期

证书引用会强制检查私钥匹配及有效期。访问名称与证书选择独立：名称可留空；名称不匹配时仅警告，不阻止引用。浏览器仍会校验实际 URL 的名称和信任链，选择证书不会自动修改 DNS 或消除浏览器证书错误。每 30 秒检查文件变化及有效期，续期后重新加载；不可用则使用内部证书，不会降级成 HTTP。显式删除被面板引用的证书之前先成功切换回内部证书，失败则阻止删除。业务站点仍保留既有引用删除保护。

默认 CA 与证书都持久化；默认叶证书在到期前自动续期。回退内部证书会再次触发浏览器信任提示，HSTS 客户端可能拒绝访问，需要信任 CA 或使用救援入口。

## 1.1.2：运行日志轮转与降低读取开销

原有挂载和环境变量兼容，更新 `CADDY_UI_IMAGE=juebanlin/caddy-ui:1.1.2` 即可。如果 Compose 写死版本，直接更新 `image:`。在项目目录执行 `docker compose pull caddy-ui` 和 `docker compose up -d --no-deps caddy-ui`。不需要清空配置或重新申请证书；容器重建会短暂中断代理。回滚可将镜像改回 1.1.1，再重建服务。

当前 `config/caddy/caddy.log` 每 16 MiB 轮转，旧文件为 `.1`、`.2`，升级前已有的超大日志可先归档。新的 `caddy-api -log-writer` 负责日志转发，原 `tail -F` 进程不再需要。Docker 日志另按 Compose 轮转。CLI 查看历史日志时也可使用 `docker compose logs --tail=100 caddy-ui`。

## 1.1.1：管理与业务 TLS 隔离

管理后台使用独立 Caddy 进程、证书缓存和存储；它只加载 /config/panel/Caddyfile（包含 listener.conf），不加载业务站点。业务进程不再导入管理监听配置。管理实例关闭自动 HTTPS，不会为管理名称触发 ACME，也不抢占业务 80/443 端口。

两个实例可以使用同一个域名。业务证书恢复原有 ACME 签发/续期流程；管理端默认证书或所选证书不会让业务签发跳过，也不会被业务端口选用。管理变更只重载管理进程，业务变更只重载业务进程。管理实例通过容器内 Unix socket /tmp/caddy-ui-panel-admin.sock 重载，不新增公网 TCP 管理端口。

升级只需替换镜像并重建容器，保留 /config 和 /data，不要删除旧证书或 access.json。之前因管理证书阻塞的待签发任务会在业务配置重新加载后按原逻辑尝试签发；实际成功仍取决于 DNS 凭据、传播和 CA 连通性。若 443 尚无业务站点/证书，它不应再返回管理默认证书。

容器监督 API 和两个 Caddy 进程，任一进程意外退出会停止容器，交由 Docker 重启策略恢复。运行时仍共享容器网络，因此管理端口不能与业务端口或宿主机服务冲突。

## 救援

cloud 的 .env 设置 CADDY_UI_RECOVERY_HTTP=1，再 docker compose up -d --force-recreate。后台临时仅监听宿主机 127.0.0.1:8888，原设置不变。在电脑执行 ssh -N -L 18888:127.0.0.1:8888 root@服务器，然后访问 http://127.0.0.1:18888 。排障完成将开关设回 0 并重建。

lan 的回环在容器内，不能直接使用上述宿主机 SSH 转发。可停容器并备份、修正 config/panel/access.json 后重建；不要删除证书/密码目录。

## 验证及防火墙

cloud 用 docker inspect -f '{{.HostConfig.NetworkMode}}' app_caddy_ui_node 检查输出 host。docker exec app_caddy_ui_node caddy-api -panel-health 检查实际后台入口，自动适配 HTTP/HTTPS。

公网业务通常开放 TCP 80/443、按需 UDP 443。管理后台仅按需允许配置的端口，建议限制来源 IP。不要开放内部 2019、9001、9002、9003。HTTP 不加密密码/会话，应通过 SSH 或可信网络访问。HTTPS 与 HTTP 使用隔离的认证 cookie；HTTPS cookie 标记 Secure。

Portainer 后端测试：curl -I http://127.0.0.1:9000/ 。通过域名测试代理：curl -I --resolve portainer.example.com:443:127.0.0.1 https://portainer.example.com/ 。端口填宿主机映射端口，而非盲目填写容器内部端口。

