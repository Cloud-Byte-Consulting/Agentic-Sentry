#!/usr/bin/env sh
set -eu

repo_dir=${1:-../agentos-policy}
lock_file=${2:-agentos-policy.lock}

lock_value() {
  key=$1
  value=$(sed -n "s/^${key}=//p" "$lock_file")
  if [ -z "$value" ]; then
    echo "missing ${key} in ${lock_file}" >&2
    exit 1
  fi
  printf '%s' "$value"
}

expected_revision=$(lock_value revision)
expected_sha=$(lock_value mcp_auth_sha256)
policy_file=${repo_dir}/policies/mcp_auth.rego

if [ ! -f "$policy_file" ]; then
  echo "canonical policy missing: ${policy_file}" >&2
  exit 1
fi

actual_revision=$(git -C "$repo_dir" rev-parse HEAD)
if [ "$actual_revision" != "$expected_revision" ]; then
  echo "agentos-policy revision mismatch: expected ${expected_revision}, got ${actual_revision}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual_sha=$(sha256sum "$policy_file" | awk '{print $1}')
else
  actual_sha=$(shasum -a 256 "$policy_file" | awk '{print $1}')
fi
if [ "$actual_sha" != "$expected_sha" ]; then
  echo "agentos-policy digest mismatch: expected ${expected_sha}, got ${actual_sha}" >&2
  exit 1
fi

if [ -e mcp-policies/policies/mcp_auth.rego ]; then
  echo "deprecated embedded policy still exists; consume agentos-policy directly" >&2
  exit 1
fi

echo "agentos-policy pin verified: ${actual_revision} (${actual_sha})"
