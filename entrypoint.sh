#!/bin/sh
set -eu

# 业务路由 / 全局片段目录 / 日志目录
mkdir -p /config/sites /etc/caddy/global.d /config/caddy
touch /config/caddy/caddy.log

# Initialize the persistent management listener before Caddy starts. Invalid
# settings must fail closed instead of silently starting a plaintext panel.
caddy-api -panel-init

# 根据已存的凭据生成 /etc/caddy/global.d/acme.conf（若无则确保文件不存在）
caddy-api -sync >> /config/caddy/caddy.log 2>&1 || true

# Supervise both isolated Caddy processes and the API. A failed child stops
# the container so Docker can restart it; TERM is forwarded to every child.
pids=""
cleanup() {
    trap - EXIT INT TERM
    for pid in $pids; do kill -TERM "$pid" 2>/dev/null || true; done
    for pid in $pids; do wait "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'exit 0' INT TERM

tail -n 0 -F /config/caddy/caddy.log &
pids="$pids $!"
caddy-api >> /config/caddy/caddy.log 2>&1 &
pids="$pids $!"

# The panel has its own certificate cache, storage and local-only admin socket.
# Its config disables automatic HTTPS so it never claims business ports.
caddy run --config /config/panel/Caddyfile --adapter caddyfile >> /config/caddy/caddy.log 2>&1 &
pids="$pids $!"
caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >> /config/caddy/caddy.log 2>&1 &
pids="$pids $!"

# BusyBox ash supports wait -n. An unexpected clean child exit is also failure.
wait -n $pids || true
exit 1
