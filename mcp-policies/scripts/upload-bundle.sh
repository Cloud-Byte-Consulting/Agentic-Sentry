#!/usr/bin/env bash
set -euo pipefail

# Upload bundle.tar.gz to object storage. Cloud-agnostic (ADR-0001).
# STORAGE_BACKEND: aws (default) | garage | azure | gcp.
#   aws|garage : aws s3 cp; Garage sets AWS_ENDPOINT_URL (e.g. http://host:3900), AWS_REGION=garage.
#   azure      : az storage blob upload to AZURE_STORAGE_ACCOUNT/AZURE_STORAGE_CONTAINER,
#                auth via AZURE_STORAGE_CONNECTION_STRING or --sas-token AZURE_STORAGE_SAS.
#   gcp        : gcloud storage cp (falls back to gsutil cp) to gs://BUNDLE_BUCKET.
# ponytail: CI installs all three CLIs, but at deploy time only the configured
# backend's CLI and credentials are required.

BUNDLE_FILE="${1:-bundle.tar.gz}"
SHA="${2:-${GITHUB_SHA:-${GITEA_SHA:-local}}}"
BUCKET="${BUNDLE_BUCKET:-agentic-sentry-policies}"
PREFIX="${BUNDLE_PREFIX:-bundles/mcp-auth}"
BACKEND="${STORAGE_BACKEND:-aws}"

# skip-vs-fail toggle: when BUNDLE_UPLOAD_OPTIONAL=true, a "backend not configured"
# situation is a clean no-op (exit 0) so validation-only CI stays green. Default is
# strict (exit 1) so an intentional upload that is misconfigured fails loudly.
not_configured() {
  if [[ "${BUNDLE_UPLOAD_OPTIONAL:-}" == "true" ]]; then
    echo "skipping upload: $1 ($BACKEND not configured)"
    exit 0
  fi
  echo "$1" >&2
  exit 1
}

if [[ ! -f "$BUNDLE_FILE" ]]; then
  echo "Bundle not found: $BUNDLE_FILE" >&2
  exit 1
fi

DEST_VERSIONED="${PREFIX}/${SHA}/${BUNDLE_FILE##*/}"
DEST_LATEST="${PREFIX}/latest/${BUNDLE_FILE##*/}"

case "$BACKEND" in
  aws|garage)
    ENDPOINT="${AWS_ENDPOINT_URL:-${GARAGE_S3_PUBLIC_URL:-}}"
    if [[ -z "${AWS_ACCESS_KEY_ID:-}" || -z "${AWS_SECRET_ACCESS_KEY:-}" ]]; then
      not_configured "Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY for $BACKEND uploads"
    fi
    if [[ "$BACKEND" == "garage" && -z "$ENDPOINT" ]]; then
      not_configured "Set AWS_ENDPOINT_URL or GARAGE_S3_PUBLIC_URL for Garage uploads"
    fi
    export AWS_REGION="${AWS_REGION:-garage}"
    S3_ARGS=()
    if [[ -n "$ENDPOINT" ]]; then
      S3_ARGS=(--endpoint-url "$ENDPOINT")
    fi
    aws s3 cp "${S3_ARGS[@]}" "$BUNDLE_FILE" "s3://${BUCKET}/${DEST_VERSIONED}"
    aws s3 cp "${S3_ARGS[@]}" "$BUNDLE_FILE" "s3://${BUCKET}/${DEST_LATEST}"
    ;;
  azure)
    if [[ -z "${AZURE_STORAGE_ACCOUNT:-}" ]]; then
      not_configured "Set AZURE_STORAGE_ACCOUNT for azure uploads"
    fi
    CONTAINER="${AZURE_STORAGE_CONTAINER:-$BUCKET}"
    AZ_AUTH=()
    if [[ -n "${AZURE_STORAGE_CONNECTION_STRING:-}" ]]; then
      AZ_AUTH=(--connection-string "$AZURE_STORAGE_CONNECTION_STRING")
    elif [[ -n "${AZURE_STORAGE_SAS:-}" ]]; then
      AZ_AUTH=(--account-name "$AZURE_STORAGE_ACCOUNT" --sas-token "$AZURE_STORAGE_SAS")
    else
      not_configured "Set AZURE_STORAGE_CONNECTION_STRING or AZURE_STORAGE_SAS for azure uploads"
    fi
    az storage blob upload --overwrite "${AZ_AUTH[@]}" -c "$CONTAINER" -f "$BUNDLE_FILE" -n "$DEST_VERSIONED"
    az storage blob upload --overwrite "${AZ_AUTH[@]}" -c "$CONTAINER" -f "$BUNDLE_FILE" -n "$DEST_LATEST"
    ;;
  gcp)
    if command -v gcloud >/dev/null 2>&1; then
      gcloud storage cp "$BUNDLE_FILE" "gs://${BUCKET}/${DEST_VERSIONED}"
      gcloud storage cp "$BUNDLE_FILE" "gs://${BUCKET}/${DEST_LATEST}"
    else
      gsutil cp "$BUNDLE_FILE" "gs://${BUCKET}/${DEST_VERSIONED}"
      gsutil cp "$BUNDLE_FILE" "gs://${BUCKET}/${DEST_LATEST}"
    fi
    ;;
  *)
    printf 'Unknown storage backend: %s (use aws, garage, azure, or gcp)\n' "$BACKEND" >&2
    exit 1
    ;;
esac

echo "Uploaded to ${DEST_VERSIONED} and ${DEST_LATEST}"
