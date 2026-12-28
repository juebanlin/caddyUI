#!/bin/sh
set -eu

# 业务路由 / 全局片段目录 / 日志目录
mkdir -p /config/sites /etc/caddy/global.d /config/caddy

# Initialize the persistent management listener before Caddy starts. Invalid
# settings must fail closed instead of silently starting a plaintext panel.
caddy-api -panel-init

# A private, unlinked FIFO fans process output into a single rotating writer.
pipe_dir=$(mktemp -d)
mkfifo "$pipe_dir/log"
caddy-api -log-writer < "$pipe_dir/log" &
writer=$!
exec 3>"$pipe_dir/log"
rm -f "$pipe_dir/log"
rmdir "$pipe_dir"

# Supervise both isolated Caddy processes and the API. A failed child stops
# the container so Docker can restart it; TERM is forwarded to every child.
pids=""
cleanup() {
    trap - EXIT INT TERM
    exec 3>&-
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
    # Let the writer drain the pipe after all producers exit, but bound shutdown.
    remaining=20
    while kill -0 "$writer" 2>/dev/null && [ "$remaining" -gt 0 ]; do
        sleep 0.1
        remaining=$((remaining - 1))
    done
    kill -KILL "$writer" 2>/dev/null || true
    wait "$writer" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 0' INT TERM

# Retry migration in the server only if the initial sync failed.
if caddy-api -sync >&3 2>&1 3>&-; then
    caddy-api -synced >&3 2>&1 3>&- &
else
    caddy-api >&3 2>&1 3>&- &
fi
pids="$pids $!"

# The panel has its own certificate cache, storage and local-only admin socket.
# Its config disables automatic HTTPS so it never claims business ports.
caddy run --config /config/panel/Caddyfile --adapter caddyfile >&3 2>&1 3>&- &
pids="$pids $!"
caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >&3 2>&1 3>&- &
pids="$pids $!"

# Avoid relying on shell-specific wait -n PID-list semantics. Poll all children
# so even an early startup exit is observed, including one reaped before a
# wait -n could be entered.
while :; do
    for pid in $pids "$writer"; do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "Supervised process $pid exited; stopping container" >&2
            exit 1
        fi
    done
    # Waiting on an asynchronous sleep lets TERM/INT interrupt promptly.
    sleep 1 &
    wait "$!" || true
done
