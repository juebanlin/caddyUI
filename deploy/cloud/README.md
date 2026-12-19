# Cloud：Linux 宿主机网络

1. 将本目录的 docker-compose.yml 与 .env.example 放入 /data/caddy-ui，复制 .env.example 为 .env。
2. 确认 CADDY_BASE_DIR 沿用原持久化目录，CADDY_UI_TLS_HOST 可留空，或填实际访问域名 / IP。默认仅 HTTPS 8443，内部证书。
3. 停用占用相同端口的旧系统 Caddy，执行 docker compose config -q，再执行 docker compose up -d。
4. 使用 docker inspect -f '{{.HostConfig.NetworkMode}}' app_caddy_ui_node 验证输出 host。访问 https://服务器地址:8443/。

后台内部证书默认不受浏览器信任，后续可在系统设置中引用正式证书。管理员沿用旧密码；首次部署密码在 config/initial-admin-password。

反向代理目标 127.0.0.1 指向宿主机。例如 Portainer 发布 127.0.0.1:9000:9000，目标填写 http://127.0.0.1:9000。不需要向公网开放后端端口。

管理入口绑定由应用自身控制，不由 Docker ports 控制。HTTP/HTTPS 端口和地址可分别在系统设置中修改。完整说明及 SSH 救援见 [部署说明](../README.md)。
