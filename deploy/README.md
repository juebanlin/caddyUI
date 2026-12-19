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

请设置 CADDY_UI_TLS_HOST 为实际访问名称。默认证书由持久化内部 CA 签发，首次浏览器会提示不信任。CA 公钥证书在 config/panel/root.crt，确认来源后可导入客户端信任；不要分享 root.key 或其他私钥。

## 首次配置与升级

新安装默认 HTTPS 8443。未提供初始化模式的已有部署会保留 HTTP 8888；这通过原管理员密码文件判断。显式设置 CADDY_UI_ADMIN_MODE 可以在第一次升级初始化面板配置时选择 HTTPS。已有 data/config 不要删除。

初始化环境变量只在 config/panel/access.json 不存在时读取，防止重建容器覆盖 UI 修改。后续在“系统设置 → 管理后台访问”切换模式、分别设置 HTTP/HTTPS 绑定 IP 和端口、填写访问名称、选择已有证书。没有引用证书则使用内部证书。

修改后端口/绑定立即应用；如原地址已关闭，使用新的入口重新登录。仅容器启动的初始化变量变化无需期望覆盖 UI 设置。保留 SSH 等管理渠道，网络不可达不等于服务未监听。

## 证书生命周期

证书引用会检查私钥匹配、有效期与访问名称。每 30 秒检查文件变化及有效期，续期后重新加载；不可用则使用内部证书，不会降级成 HTTP。显式删除被面板引用的证书之前先成功切换回内部证书，失败则阻止删除。业务站点仍保留既有引用删除保护。

默认 CA 与证书都持久化；默认叶证书在到期前自动续期。回退内部证书会再次触发浏览器信任提示，HSTS 客户端可能拒绝访问，需要信任 CA 或使用救援入口。

## 救援

cloud 的 .env 设置 CADDY_UI_RECOVERY_HTTP=1，再 docker compose up -d --force-recreate。后台临时仅监听宿主机 127.0.0.1:8888，原设置不变。在电脑执行 ssh -N -L 18888:127.0.0.1:8888 root@服务器，然后访问 http://127.0.0.1:18888 。排障完成将开关设回 0 并重建。

lan 的回环在容器内，不能直接使用上述宿主机 SSH 转发。可停容器并备份、修正 config/panel/access.json 后重建；不要删除证书/密码目录。

## 验证及防火墙

cloud 用 docker inspect -f '{{.HostConfig.NetworkMode}}' app_caddy_ui_node 检查输出 host。docker exec app_caddy_ui_node caddy-api -panel-health 检查实际后台入口，自动适配 HTTP/HTTPS。

公网业务通常开放 TCP 80/443、按需 UDP 443。管理后台仅按需允许配置的端口，建议限制来源 IP。不要开放内部 2019、9001、9002、9003。HTTP 不加密密码/会话，应通过 SSH 或可信网络访问。HTTPS 与 HTTP 使用隔离的认证 cookie；HTTPS cookie 标记 Secure。

Portainer 后端测试：curl -I http://127.0.0.1:9000/ 。通过域名测试代理：curl -I --resolve portainer.example.com:443:127.0.0.1 https://portainer.example.com/ 。端口填宿主机映射端口，而非盲目填写容器内部端口。

