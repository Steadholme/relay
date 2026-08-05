#!/bin/sh
set -eu

: "${CPA_API_KEY:?CPA_API_KEY is required}"
case "$CPA_API_KEY" in
  *[!A-Za-z0-9._~+/=-]*)
    echo "CPA_API_KEY contains characters that cannot be represented safely" >&2
    exit 1
    ;;
esac

auth_dir=/var/lib/cpa/auth
config_path=/run/cpa/config.yaml
mkdir -p "$auth_dir" /run/cpa
chmod 0700 "$auth_dir"
chmod 0700 /run/cpa

if [ -d /bootstrap ] && [ -z "$(find "$auth_dir" -mindepth 1 -print -quit)" ]; then
  cp -a /bootstrap/. "$auth_dir/"
fi
find "$auth_dir" -type d -exec chmod 0700 {} \;
find "$auth_dir" -type f -exec chmod 0600 {} \;

umask 077
cat >"$config_path" <<EOF
host: "0.0.0.0"
port: 8317
tls:
  enable: false
remote-management:
  allow-remote: false
  secret-key: ""
  disable-control-panel: true
  disable-auto-update-panel: true
auth-dir: "$auth_dir"
api-keys:
  - '$CPA_API_KEY'
debug: false
pprof:
  enable: false
plugins:
  enabled: false
commercial-mode: true
logging-to-file: false
request-log: false
usage-statistics-enabled: false
passthrough-headers: false
request-retry: 0
max-retry-credentials: 1
max-retry-interval: 0
disable-cooling: true
save-cooldown-status: false
transient-error-cooldown-seconds: -1
routing:
  strategy: "round-robin"
  session-affinity: false
EOF

exec /opt/cpa/CLIProxyAPI --config "$config_path" --local-model
