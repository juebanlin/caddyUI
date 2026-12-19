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
    # Bound graceful shutdown, including long-lived proxy connections. Leave
    # room inside the documented Docker stop_grace_period of 30 seconds.
    remaining=200
    while [ "$remaining" -gt 0 ]; do
        running=false
        for pid in $pids; do
            if kill -0 "$pid" 2>/dev/null; then running=true; fi
        done
        [ "$running" = true ] || break
        sleep 0.1
        remaining=$((remaining - 1))
    done
    for pid in $pids; do kill -KILL "$pid" 2>/dev/null || true; done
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

# Avoid relying on shell-specific wait -n PID-list semantics. Poll all children
# so even an early startup exit is observed, including one reaped before a
# wait -n could be entered.
while :; do
    for pid in $pids; do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "Supervised process $pid exited; stopping container" >&2
            exit 1
        fi
    done
    # Waiting on an asynchronous sleep lets TERM/INT interrupt promptly.
    sleep 1 &
    wait "$!" || true
done
