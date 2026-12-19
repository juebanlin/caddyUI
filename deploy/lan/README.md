# LAN：独立内网 IP

1. 将本目录的 docker-compose.yml 与 .env.example 放入部署目录，复制 .env.example 为 .env。
2. 修改 CADDY_BASE_DIR 为实际数据根目录，升级时沿用旧目录；修改 LAN_NETWORK 为已有外部 Docker 网络，修改 CADDY_LAN_IP 为该网络中空闲的 IP。
3. CADDY_UI_TLS_HOST 可留空，或填实际访问的独立 IP / 域名。默认仅 HTTPS，内部证书，端口 8443。
4. 执行 docker compose config -q，再执行 docker compose up -d。访问 https://独立IP:8443/。

浏览器首次会提示内部证书不受信任。管理员沿用旧密码；首次部署密码在 config/initial-admin-password。后续可在系统设置中引用正式证书。

反向代理目标使用后端的内网 IP，不能用 127.0.0.1 指向宿主机。无需发布 Docker ports。宿主机能否访问独立 IP 取决于网络驱动与路由，macvlan 默认的宿主机隔离需要另外配置。

完整说明见 [部署说明](../README.md)。
