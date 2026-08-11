#!/bin/sh
set -eu

: "${CPA_API_KEY:?CPA_API_KEY is required}"
: "${CPA_MANAGEMENT_SECRET_BCRYPT:?CPA_MANAGEMENT_SECRET_BCRYPT is required}"
: "${CPA_DISABLE_DIRECT_OAUTH_CALLBACKS:?CPA_DISABLE_DIRECT_OAUTH_CALLBACKS is required}"
if [ "$CPA_DISABLE_DIRECT_OAUTH_CALLBACKS" != "true" ]; then
  echo "CPA_DISABLE_DIRECT_OAUTH_CALLBACKS must be true in the W33D fleet image" >&2
  exit 1
fi
case "$CPA_API_KEY" in
  *[!A-Za-z0-9._~+/=-]*)
    echo "CPA_API_KEY contains characters that cannot be represented safely" >&2
    exit 1
    ;;
esac
case "$CPA_MANAGEMENT_SECRET_BCRYPT" in
  \$2a\$*|\$2b\$*|\$2y\$*) ;;
  *)
    echo "CPA_MANAGEMENT_SECRET_BCRYPT must be a bcrypt hash" >&2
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
  allow-remote: true
  secret-key: '$CPA_MANAGEMENT_SECRET_BCRYPT'
  disable-control-panel: false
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

export MANAGEMENT_STATIC_PATH=/opt/cpa/management.html
exec /opt/cpa/CLIProxyAPI --config "$config_path" --local-model
