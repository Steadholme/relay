#!/usr/bin/env bash
set -Eeuo pipefail

readonly upstream_image="${CPA_SMOKE_UPSTREAM_IMAGE:-steadholme/cpa:dev}"
readonly console_image="${CPA_SMOKE_CONSOLE_IMAGE:-steadholme/cpa-sidecar:dev}"
readonly verdict_image="${CPA_SMOKE_VERDICT_IMAGE:-python:3.13-alpine}"

script_dir="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly script_dir
readonly verdict_mock_path="$script_dir/cpa-verdict-mock.py"
readonly asset_readme_path="$script_dir/../assets/cpa/README.md"

for prerequisite in docker openssl python3 sed; do
    command -v "$prerequisite" >/dev/null || {
        echo "missing prerequisite: $prerequisite" >&2
        exit 1
    }
done
python3 -c 'import bcrypt' >/dev/null

if [[ ! -f "$verdict_mock_path" || ! -f "$asset_readme_path" ]]; then
    echo "CPA smoke-test fixture or asset metadata is missing" >&2
    exit 1
fi
for image in "$upstream_image" "$console_image" "$verdict_image"; do
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        echo "required local image is missing: $image" >&2
        exit 1
    fi
done

read_csp_hash() {
    python3 -c 'import pathlib, sys; tick=chr(96); prefix=f"- {sys.argv[2]}: {tick}"; matches=[line[len(prefix):-1] for line in pathlib.Path(sys.argv[1]).read_text().splitlines() if line.startswith(prefix) and line.endswith(tick)]; print(matches[0] if len(matches) == 1 else "")' "$1" "$2"
}

expected_script_hash="$(read_csp_hash "$asset_readme_path" Script)"
expected_style_hash="$(read_csp_hash "$asset_readme_path" Style)"
readonly expected_script_hash expected_style_hash
if [[ ! "$expected_script_hash" =~ ^sha256-[A-Za-z0-9+/]{43}=$ ]] ||
    [[ ! "$expected_style_hash" =~ ^sha256-[A-Za-z0-9+/]{43}=$ ]]; then
    echo "CPA asset README does not contain one valid script/style CSP hash pair" >&2
    exit 1
fi

run_suffix="$(date +%s)-$$-$(openssl rand -hex 4)"
readonly run_suffix
readonly resource_prefix="w33d-cpa-step7-$run_suffix"
readonly upstream_name="$resource_prefix-upstream"
readonly console_name="$resource_prefix-console"
readonly verdict_name="$resource_prefix-verdict"
readonly network_name="$resource_prefix-net"
readonly volume_name="$resource_prefix-auth"

created_upstream=false
created_console=false
created_verdict=false
created_network=false
created_volume=false
current_probe_name=""

cleanup() {
    local exit_status=$?
    set +e
    if [[ -n "$current_probe_name" ]]; then
        docker container rm --force "$current_probe_name" >/dev/null 2>&1
    fi
    if [[ "$created_console" == true ]]; then
        docker container rm --force "$console_name" >/dev/null 2>&1
    fi
    if [[ "$created_upstream" == true ]]; then
        docker container rm --force "$upstream_name" >/dev/null 2>&1
    fi
    if [[ "$created_verdict" == true ]]; then
        docker container rm --force "$verdict_name" >/dev/null 2>&1
    fi
    if [[ "$created_network" == true ]]; then
        docker network rm "$network_name" >/dev/null 2>&1
    fi
    if [[ "$created_volume" == true ]]; then
        docker volume rm "$volume_name" >/dev/null 2>&1
    fi
    return "$exit_status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if docker container inspect "$upstream_name" >/dev/null 2>&1 ||
    docker container inspect "$console_name" >/dev/null 2>&1 ||
    docker container inspect "$verdict_name" >/dev/null 2>&1 ||
    docker network inspect "$network_name" >/dev/null 2>&1 ||
    docker volume inspect "$volume_name" >/dev/null 2>&1; then
    echo "refusing to reuse an existing CPA smoke-test resource" >&2
    exit 1
fi

management_secret="$(openssl rand -hex 32)"
management_hash="$(CPA_SMOKE_SECRET="$management_secret" python3 -c 'import bcrypt, os; print(bcrypt.hashpw(os.environ.pop("CPA_SMOKE_SECRET").encode(), bcrypt.gensalt(rounds=12)).decode())')"
api_key="$(openssl rand -hex 32)"
gateway_key="$(openssl rand -hex 32)"
zone_key="$(openssl rand -hex 32)"
authz_key="$(openssl rand -hex 32)"
authz_v2_current_key="$(openssl rand -hex 32)"
callback_key="$(openssl rand -hex 32)"
verdict_token="$(openssl rand -hex 32)"
wrong_authz_v2_key="$(openssl rand -hex 32)"
bad_management_secret="$(openssl rand -hex 32)"
readonly management_secret management_hash api_key gateway_key zone_key authz_key
readonly authz_v2_current_key callback_key verdict_token wrong_authz_v2_key bad_management_secret
readonly authz_v2_current_kid="cpa-smoke-current"
readonly authz_v2_unknown_kid="cpa-smoke-unknown"

secret_material=(
    "$management_secret"
    "$management_hash"
    "$api_key"
    "$gateway_key"
    "$zone_key"
    "$authz_key"
    "$authz_v2_current_key"
    "$callback_key"
    "$verdict_token"
    "$wrong_authz_v2_key"
    "$bad_management_secret"
)
readonly secret_material

hmac_sha256() {
    local key="$1"
    CPA_SMOKE_HMAC_KEY="$key" python3 -c 'import hashlib, hmac, os, sys; key=os.environ.pop("CPA_SMOKE_HMAC_KEY").encode(); sys.stdout.write(hmac.new(key, sys.stdin.buffer.read(), hashlib.sha256).hexdigest())'
}

wait_for_health() {
    local container_name="$1"
    local status
    for _ in {1..90}; do
        status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$container_name")"
        case "$status" in
            healthy) return 0 ;;
            exited | dead | unhealthy)
                echo "$container_name entered terminal state: $status" >&2
                return 1
                ;;
        esac
        sleep 1
    done
    echo "$container_name did not become healthy" >&2
    return 1
}

docker network create --internal "$network_name" >/dev/null
created_network=true
docker volume create "$volume_name" >/dev/null
created_volume=true

docker run --detach \
    --pull=never \
    --name "$verdict_name" \
    --network "$network_name" \
    --read-only \
    --user 65532:65532 \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --pids-limit 32 \
    --memory 64m \
    --cpus 0.25 \
    --health-cmd 'python3 -c '\''import socket; socket.create_connection(("127.0.0.1", 9140), 1).close()'\''' \
    --health-interval 1s \
    --health-timeout 2s \
    --health-retries 30 \
    --health-start-period 1s \
    --env PYTHONDONTWRITEBYTECODE=1 \
    --env "VERDICT_MOCK_TOKEN=$verdict_token" \
    --env 'VERDICT_MOCK_SUBJECT=user:step7-user' \
    --mount "type=bind,src=$verdict_mock_path,dst=/opt/cpa-verdict-mock.py,readonly" \
    --entrypoint python3 \
    "$verdict_image" -B /opt/cpa-verdict-mock.py >/dev/null
created_verdict=true
wait_for_health "$verdict_name"

docker run --detach \
    --pull=never \
    --name "$upstream_name" \
    --network "$network_name" \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --pids-limit 128 \
    --memory 512m \
    --cpus 1 \
    --health-cmd 'wget -q -O - http://127.0.0.1:8317/healthz' \
    --health-interval 1s \
    --health-timeout 2s \
    --health-retries 30 \
    --health-start-period 1s \
    --tmpfs /run/cpa:rw,noexec,nosuid,nodev,size=1m,uid=65532,gid=65532,mode=0700 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,uid=65532,gid=65532,mode=0700 \
    --env "CPA_API_KEY=$api_key" \
    --env "CPA_MANAGEMENT_SECRET_BCRYPT=$management_hash" \
    --env CPA_DISABLE_DIRECT_OAUTH_CALLBACKS=true \
    --env "VERDICT_URL=http://$verdict_name:9140" \
    --env "VERDICT_DECISION_TOKEN=$verdict_token" \
    --env "CPA_CALLBACK_DELEGATION_HMAC_KEY=$callback_key" \
    --volume "$volume_name:/var/lib/cpa/auth" \
    "$upstream_image" >/dev/null
created_upstream=true
wait_for_health "$upstream_name"

docker run --detach \
    --pull=never \
    --name "$console_name" \
    --network "$network_name" \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --pids-limit 64 \
    --memory 64m \
    --cpus 0.25 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=8m \
    --env CPA_SIDECAR_ADDR=:8318 \
    --env "CPA_UPSTREAM=http://$upstream_name:8317" \
    --env "GATEWAY_HMAC_KEY=$gateway_key" \
    --env "GATEWAY_ZONE_HMAC_KEY=$zone_key" \
    --env "GATEWAY_AUTHZ_HMAC_KEY=$authz_key" \
    --env "GATEWAY_AUTHZ_CTX_V2_HMAC_KID_CURRENT=$authz_v2_current_kid" \
    --env "GATEWAY_AUTHZ_CTX_V2_HMAC_KEY_CURRENT=$authz_v2_current_key" \
    --env "VERDICT_URL=http://$verdict_name:9140" \
    --env "VERDICT_DECISION_TOKEN=$verdict_token" \
    --env "CPA_CALLBACK_DELEGATION_HMAC_KEY=$callback_key" \
    --env CPA_CONSOLE_ORIGIN=https://cpa.w33d.xyz \
    --env CPA_GATEWAY_ROUTE=cpa-root \
    --env CPA_GATEWAY_ZONE=internal \
    --env CPA_REQUIRED_PERMISSION=cpa.console.enter \
    --env CPA_REQUIRED_OBJECT=route:cpa-root \
    --env CPA_REQUIRED_RISK=critical \
    --env "CPA_MANAGEMENT_SECRET=$management_secret" \
    --env "CPA_MANAGEMENT_SECRET_BCRYPT=$management_hash" \
    --env AUDIT_ENABLED=off \
    "$console_image" >/dev/null
created_console=true
wait_for_health "$console_name"

readonly client_image="$upstream_image"
readonly subject="step7-user"
readonly canonical_subject="user:$subject"
readonly groups="users"
readonly decision_id="dec_0123456789abcdef0123456789abcdef"

container_wget() {
    docker run --rm \
        --pull=never \
        --network "$network_name" \
        --entrypoint wget \
        "$client_image" \
        "$@"
}

gateway_wget() {
    local v2_kid="$1"
    local v2_signing_key="$2"
    local minute context_timestamp context_expiry
    local identity_message identity_signature zone_message zone_signature
    local authz_message authz_signature authz_v2_message authz_v2_signature
    shift 2

    minute="$(($(date +%s) / 60))"
    context_timestamp="$(date +%s)"
    context_expiry="$((context_timestamp + 90))"
    identity_message="$(printf '%s\n%s\n%s' "$subject" "$groups" "$minute")"
    identity_signature="$(printf '%s' "$identity_message" | hmac_sha256 "$gateway_key")"
    zone_message="$(printf '%s\n%s\n%s\n%s\n%s' 'holdfast.gateway-zone.v1' 'cpa-root' 'cpa.w33d.xyz' 'internal' "$minute")"
    zone_signature="$(printf '%s' "$zone_message" | hmac_sha256 "$zone_key")"
    authz_message="$(printf '%s\n%s\n%s\n%s\n%s\n%s\n%s' 'v1' 'cpa.console.enter' 'route:cpa-root' 'Allow' "$decision_id" '42' "$context_timestamp")"
    authz_signature="$(printf '%s' "$authz_message" | hmac_sha256 "$authz_key")"
    authz_v2_message="$(printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s' \
        'holdfast.authz-context.v2' "$v2_kid" 'sluice' "$canonical_subject" 'cpa-root' \
        'cpa.w33d.xyz' 'internal' 'cpa.console.enter' '1' 'route' 'cpa-root' 'critical' \
        'Allow' "$decision_id" '42' "$context_timestamp" "$context_expiry")"
    authz_v2_signature="$(printf '%s' "$authz_v2_message" | hmac_sha256 "$v2_signing_key")"

    container_wget \
        --header='Host: cpa.w33d.xyz' \
        --header="X-Auth-Subject: $subject" \
        --header="X-Auth-Groups: $groups" \
        --header="X-Auth-Sig: $identity_signature" \
        --header='X-Gateway-Zone: internal' \
        --header="X-Gateway-Zone-Sig: $zone_signature" \
        --header='X-Auth-Permission: cpa.console.enter' \
        --header='X-Auth-Object: route:cpa-root' \
        --header='X-Auth-Decision: Allow' \
        --header="X-Auth-Decision-Id: $decision_id" \
        --header='X-Auth-Revocation-Epoch: 42' \
        --header="X-Auth-Context-Timestamp: $context_timestamp" \
        --header="X-Auth-Context-Sig: $authz_signature" \
        --header="X-Auth-Ctx2-Kid: $v2_kid" \
        --header='X-Auth-Ctx2-Issuer: sluice' \
        --header="X-Auth-Ctx2-Subject: $canonical_subject" \
        --header='X-Auth-Ctx2-Route: cpa-root' \
        --header='X-Auth-Ctx2-Audience: cpa.w33d.xyz' \
        --header='X-Auth-Ctx2-Zone: internal' \
        --header='X-Auth-Ctx2-Permission: cpa.console.enter' \
        --header='X-Auth-Ctx2-Resource-Ver: 1' \
        --header='X-Auth-Ctx2-Resource-Type: route' \
        --header='X-Auth-Ctx2-Resource-Id: cpa-root' \
        --header='X-Auth-Ctx2-Risk: critical' \
        --header='X-Auth-Ctx2-Decision: Allow' \
        --header="X-Auth-Ctx2-Decision-Id: $decision_id" \
        --header='X-Auth-Ctx2-Policy-Epoch: 42' \
        --header="X-Auth-Ctx2-Issued-At: $context_timestamp" \
        --header="X-Auth-Ctx2-Expiry: $context_expiry" \
        --header="X-Auth-Ctx2-Sig: $authz_v2_signature" \
        "$@"
}

signed_wget() {
    gateway_wget "$authz_v2_current_kid" "$authz_v2_current_key" "$@"
}

assert_http_result() {
    local expected_status="$1"
    local request_status="$2"
    local output="$3"
    local label="$4"
    if ! grep -Eq "HTTP/[0-9.]+[[:space:]]+$expected_status([[:space:]]|$)" <<<"$output"; then
        echo "$label did not return HTTP $expected_status" >&2
        return 1
    fi
    if ((expected_status < 400)); then
        if ((request_status != 0)); then
            echo "$label returned an unexpected wget failure" >&2
            return 1
        fi
    elif ((request_status == 0)); then
        echo "$label unexpectedly succeeded" >&2
        return 1
    fi
}

expect_signed_status() {
    local expected_status="$1"
    local label="$2"
    local output request_status
    shift 2
    set +e
    output="$(signed_wget -S -O /dev/null "$@" 2>&1)"
    request_status=$?
    set -e
    assert_http_result "$expected_status" "$request_status" "$output" "$label"
}

expect_gateway_status() {
    local expected_status="$1"
    local label="$2"
    local v2_kid="$3"
    local v2_signing_key="$4"
    local output request_status
    shift 4
    set +e
    output="$(gateway_wget "$v2_kid" "$v2_signing_key" -S -O /dev/null "$@" 2>&1)"
    request_status=$?
    set -e
    assert_http_result "$expected_status" "$request_status" "$output" "$label"
    if ((expected_status == 503)); then
        grep -Eiq 'Retry-After:[[:space:]]*5' <<<"$output" || {
            echo "$label did not return Retry-After: 5" >&2
            return 1
        }
    fi
}

expect_plain_status() {
    local expected_status="$1"
    local label="$2"
    local output request_status
    shift 2
    set +e
    output="$(container_wget -S -O /dev/null "$@" 2>&1)"
    request_status=$?
    set -e
    assert_http_result "$expected_status" "$request_status" "$output" "$label"
}

docker run --rm --pull=never --network "$network_name" --entrypoint wget "$client_image" \
    -q -O /dev/null "http://$console_name:8318/readyz"

for provider in anthropic codex antigravity; do
    expect_plain_status 404 "disabled direct $provider OAuth callback" \
        "http://$upstream_name:8317/$provider/callback?state=step7-direct-callback&code=blocked"
done

expect_plain_status 404 "Verdict path validation" \
    --method=POST "http://$verdict_name:9140/not-a-check"
expect_plain_status 401 "Verdict bearer validation" \
    --header='Content-Type: application/json' \
    --method=POST --body-data='{}' "http://$verdict_name:9140/api/v2/check"
expect_plain_status 415 "Verdict content-type validation" \
    --header="Authorization: Bearer $verdict_token" \
    --header='Content-Type: text/plain' \
    --method=POST --body-data='{}' "http://$verdict_name:9140/api/v2/check"
expect_plain_status 400 "Verdict body validation" \
    --header="Authorization: Bearer $verdict_token" \
    --header='Content-Type: application/json' \
    --method=POST --body-data='{}' "http://$verdict_name:9140/api/v2/check"

panel_headers="$(signed_wget -S -O /dev/null "http://$console_name:8318/management.html" 2>&1)"
grep -Eq 'HTTP/[0-9.]+[[:space:]]+200([[:space:]]|$)' <<<"$panel_headers"
grep -Fq "script-src '$expected_script_hash'" <<<"$panel_headers"
grep -Fq "style-src-elem '$expected_style_hash'" <<<"$panel_headers"
grep -Fq "frame-ancestors 'none'" <<<"$panel_headers"
if grep -Fq "script-src 'unsafe-inline'" <<<"$panel_headers"; then
    echo "CPA panel CSP allows inline scripts" >&2
    exit 1
fi

expect_plain_status 403 "anonymous panel" \
    --header='Host: cpa.w33d.xyz' \
    "http://$console_name:8318/management.html"
expect_signed_status 403 "OAuth start without fetch metadata" \
    --header='Origin: https://cpa.w33d.xyz' \
    --method=POST \
    "http://$console_name:8318/v0/management/anthropic-auth-url"
expect_gateway_status 403 "wrong authz-context v2 key" \
    "$authz_v2_current_kid" "$wrong_authz_v2_key" \
    "http://$console_name:8318/management.html"
expect_gateway_status 503 "unknown authz-context v2 KID" \
    "$authz_v2_unknown_kid" "$authz_v2_current_key" \
    "http://$console_name:8318/management.html"

auth_files="$(signed_wget -q -O - "http://$console_name:8318/v0/management/auth-files")"
python3 -c 'import json, sys; payload=json.load(sys.stdin); assert isinstance(payload.get("files"), list)' <<<"$auth_files"

expect_signed_status 403 "Verdict Deny" \
    --header='Origin: https://cpa.w33d.xyz' \
    --header='Sec-Fetch-Site: same-origin' \
    --header='Content-Type: application/json' \
    --method=DELETE \
    --body-data='{"names":["alpha.json","beta.json"]}' \
    "http://$console_name:8318/v0/management/auth-files"

set +e
unavailable_output="$(signed_wget \
    --header='Origin: https://cpa.w33d.xyz' \
    --header='Sec-Fetch-Site: same-origin' \
    --header='Content-Type: application/json' \
    --method=DELETE \
    --body-data='{"names":["alpha.json","unavailable.json"]}' \
    -S -O /dev/null "http://$console_name:8318/v0/management/auth-files" 2>&1)"
unavailable_status=$?
set -e
assert_http_result 503 "$unavailable_status" "$unavailable_output" "Verdict Indeterminate"
grep -Eiq 'Retry-After:[[:space:]]*5' <<<"$unavailable_output"

expect_signed_status 404 "unregistered management route" \
    "http://$console_name:8318/v0/management/config"
expect_signed_status 400 "bulk delete query shortcut" \
    --header='Origin: https://cpa.w33d.xyz' \
    --header='Sec-Fetch-Site: same-origin' \
    --header='Content-Type: application/json' \
    --method=DELETE \
    --body-data='{"names":["alpha.json"]}' \
    "http://$console_name:8318/v0/management/auth-files?all=true"
expect_signed_status 400 "empty auth-file batch" \
    --header='Origin: https://cpa.w33d.xyz' \
    --header='Sec-Fetch-Site: same-origin' \
    --header='Content-Type: application/json' \
    --method=DELETE \
    --body-data='{"names":[]}' \
    "http://$console_name:8318/v0/management/auth-files"
oversized_batch="$(python3 -c 'import json; print(json.dumps({"names": [f"item-{index}.json" for index in range(51)]}, separators=(",", ":")))')"
expect_signed_status 400 "oversized auth-file batch" \
    --header='Origin: https://cpa.w33d.xyz' \
    --header='Sec-Fetch-Site: same-origin' \
    --header='Content-Type: application/json' \
    --method=DELETE \
    --body-data="$oversized_batch" \
    "http://$console_name:8318/v0/management/auth-files"

assert_no_secret_output() {
    local output="$1"
    local secret
    for secret in "${secret_material[@]}"; do
        if [[ -n "$secret" && "$output" == *"$secret"* ]]; then
            echo "credential material leaked in configuration error output" >&2
            return 1
        fi
    done
}

expect_config_failure() {
    local probe_tag="$1"
    local expected_error="$2"
    local callback_value="$3"
    local management_value="$4"
    local running=true exit_code output
    current_probe_name="$resource_prefix-probe-$probe_tag"
    if docker container inspect "$current_probe_name" >/dev/null 2>&1; then
        echo "refusing to reuse a CPA configuration probe resource" >&2
        return 1
    fi
    docker run --detach \
        --pull=never \
        --name "$current_probe_name" \
        --network "$network_name" \
        --read-only \
        --cap-drop ALL \
        --security-opt no-new-privileges \
        --tmpfs /tmp:rw,noexec,nosuid,nodev,size=8m \
        --env CPA_SIDECAR_ADDR=:8318 \
        --env "CPA_UPSTREAM=http://$upstream_name:8317" \
        --env "GATEWAY_HMAC_KEY=$gateway_key" \
        --env "GATEWAY_ZONE_HMAC_KEY=$zone_key" \
        --env "GATEWAY_AUTHZ_HMAC_KEY=$authz_key" \
        --env "GATEWAY_AUTHZ_CTX_V2_HMAC_KID_CURRENT=$authz_v2_current_kid" \
        --env "GATEWAY_AUTHZ_CTX_V2_HMAC_KEY_CURRENT=$authz_v2_current_key" \
        --env "VERDICT_URL=http://$verdict_name:9140" \
        --env "VERDICT_DECISION_TOKEN=$verdict_token" \
        --env "CPA_CALLBACK_DELEGATION_HMAC_KEY=$callback_value" \
        --env CPA_CONSOLE_ORIGIN=https://cpa.w33d.xyz \
        --env CPA_GATEWAY_ROUTE=cpa-root \
        --env CPA_GATEWAY_ZONE=internal \
        --env CPA_REQUIRED_PERMISSION=cpa.console.enter \
        --env CPA_REQUIRED_OBJECT=route:cpa-root \
        --env CPA_REQUIRED_RISK=critical \
        --env "CPA_MANAGEMENT_SECRET=$management_value" \
        --env "CPA_MANAGEMENT_SECRET_BCRYPT=$management_hash" \
        --env AUDIT_ENABLED=off \
        "$console_image" >/dev/null
    for _ in {1..50}; do
        running="$(docker inspect --format '{{.State.Running}}' "$current_probe_name")"
        [[ "$running" == false ]] && break
        sleep 0.1
    done
    if [[ "$running" != false ]]; then
        docker container rm --force "$current_probe_name" >/dev/null 2>&1
        current_probe_name=""
        echo "$probe_tag configuration was accepted instead of failing closed" >&2
        return 1
    fi
    exit_code="$(docker inspect --format '{{.State.ExitCode}}' "$current_probe_name")"
    output="$(docker logs "$current_probe_name" 2>&1)"
    docker container rm "$current_probe_name" >/dev/null
    current_probe_name=""
    if [[ "$exit_code" == 0 ]] || ! grep -Fq "$expected_error" <<<"$output"; then
        echo "$probe_tag configuration did not fail with the expected error" >&2
        return 1
    fi
    assert_no_secret_output "$output"
}

expect_config_failure \
    "missing-callback-key" \
    "CPA_CALLBACK_DELEGATION_HMAC_KEY must be printable ASCII and contain at least 32 characters" \
    "" \
    "$management_secret"
expect_config_failure \
    "reused-callback-key" \
    "CPA callback, management, and authorization-context v2 keys must be distinct" \
    "$authz_v2_current_key" \
    "$management_secret"
expect_config_failure \
    "management-key-mismatch" \
    "CPA management credential pair is invalid" \
    "$callback_key" \
    "$bad_management_secret"

test "$(docker network inspect --format '{{.Internal}}' "$network_name")" = true
test "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$verdict_name")" = true
test "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$upstream_name")" = true
test "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$console_name")" = true

echo "CPA isolated smoke test passed"
