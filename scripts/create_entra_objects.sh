#!/usr/bin/env bash
# create_entra_objects.sh — Register Agentic Sentry Gateway & Groups in Entra ID
#
# Prerequisite:
#   az login
#
# Usage:
#   ./scripts/create_entra_objects.sh
#

set -euo pipefail

APP_NAME="Agentic Sentry Gateway"
MCP_SCOPE="mcp.access"

echo "Checking azure CLI login status..."
if ! az account show &>/dev/null; then
  echo "Error: Not logged in. Please run 'az login' first."
  exit 1
fi

AZURE_TENANT_ID=$(az account show --query tenantId -o tsv)
echo "Using Tenant ID: $AZURE_TENANT_ID"

# 1. Resolve or Create the Gateway API App Registration (Resource Server)
echo "Resolving existing app registration for '$APP_NAME'..."
GATEWAY_APP_ID=$(az ad app list --display-name "$APP_NAME" --query "[0].appId" -o tsv)

if [[ -z "$GATEWAY_APP_ID" ]]; then
  echo "Creating new Entra app registration for '$APP_NAME'..."
  GATEWAY_APP_ID=$(az ad app create \
    --display-name "$APP_NAME" \
    --sign-in-audience AzureADMyOrg \
    --query appId -o tsv)
else
  echo "Found existing Gateway App (Client) ID: $GATEWAY_APP_ID"
fi

export AZURE_CLIENT_ID="$GATEWAY_APP_ID"
GATEWAY_OBJECT_ID=$(az ad app show --id "$GATEWAY_APP_ID" --query id -o tsv)

# Set identifier URI if not already set
EXISTING_URIS=$(az ad app show --id "$GATEWAY_APP_ID" --query "identifierUris[0]" -o tsv)
if [[ -z "$EXISTING_URIS" || "$EXISTING_URIS" == "null" ]]; then
  echo "Updating identifier URI to api://${GATEWAY_APP_ID}..."
  az ad app update --id "$GATEWAY_APP_ID" --identifier-uris "api://${GATEWAY_APP_ID}"
else
  echo "Identifier URI already configured: $EXISTING_URIS"
fi

# 2. Configure the API scope (mcp.access)
echo "Checking existing API scopes for '$MCP_SCOPE'..."
EXISTING_SCOPE=$(az ad app show --id "$GATEWAY_APP_ID" --query "api.oauth2PermissionScopes[?value=='$MCP_SCOPE'] | [0]")

if [[ -n "$EXISTING_SCOPE" && "$EXISTING_SCOPE" != "null" ]]; then
  SCOPE_ID=$(echo "$EXISTING_SCOPE" | jq -r '.id')
  echo "Scope '$MCP_SCOPE' already exists (ID: $SCOPE_ID). Skipping scope creation."
else
  echo "Creating new API scope '$MCP_SCOPE'..."
  SCOPE_ID=$(uuidgen)
  az rest --method PATCH \
    --uri "https://graph.microsoft.com/v1.0/applications/${GATEWAY_OBJECT_ID}" \
    --headers "Content-Type=application/json" \
    --body "{
      \"api\": {
        \"requestedAccessTokenVersion\": 2,
        \"oauth2PermissionScopes\": [{
          \"adminConsentDescription\": \"Access Agentic Sentry MCP gateway\",
          \"adminConsentDisplayName\": \"Access Agentic Sentry MCP gateway\",
          \"id\": \"${SCOPE_ID}\",
          \"isEnabled\": true,
          \"type\": \"User\",
          \"userConsentDescription\": \"Access Agentic Sentry MCP gateway on your behalf\",
          \"userConsentDisplayName\": \"Access Agentic Sentry MCP gateway\",
          \"value\": \"${MCP_SCOPE}\"
        }]
      }
    }"
fi

# Pre-authorize Azure CLI client application to avoid resource access consent errors
echo "Pre-authorizing Microsoft Azure CLI client..."
az rest --method PATCH \
  --uri "https://graph.microsoft.com/v1.0/applications/${GATEWAY_OBJECT_ID}" \
  --headers "Content-Type=application/json" \
  --body "{
    \"api\": {
      \"preAuthorizedApplications\": [{
        \"appId\": \"04b07795-8ddb-461a-bbee-02f9e1bf7b46\",
        \"delegatedPermissionIds\": [\"${SCOPE_ID}\"]
      }]
    }
  }"

# Resolve or Create Service Principal (Enterprise Application)
echo "Resolving Service Principal..."
GATEWAY_SP_ID=$(az ad sp list --filter "appId eq '$GATEWAY_APP_ID'" --query "[0].id" -o tsv)
if [[ -z "$GATEWAY_SP_ID" ]]; then
  echo "Creating Service Principal..."
  az ad sp create --id "$GATEWAY_APP_ID" &>/dev/null || true
  GATEWAY_SP_ID=$(az ad sp show --id "$GATEWAY_APP_ID" --query id -o tsv)
else
  echo "Service Principal already exists (ID: $GATEWAY_SP_ID)"
fi

# 3. Configure optional groups claim on the app registration
echo "Configuring optional groups claim..."
az rest --method PATCH \
  --uri "https://graph.microsoft.com/v1.0/applications/${GATEWAY_OBJECT_ID}" \
  --headers "Content-Type=application/json" \
  --body '{"groupMembershipClaims":"ApplicationGroup","optionalClaims":{"accessToken":[{"name":"groups","essential":false}],"idToken":[{"name":"groups","essential":false}]}}'

# 4. Resolve or Create the three security groups
echo "Resolving security groups..."
READERS_ID=$(az ad group list --display-name agent-readers --query "[0].id" -o tsv)
if [[ -z "$READERS_ID" ]]; then
  echo "Creating group agent-readers..."
  READERS_ID=$(az ad group create --display-name agent-readers --mail-nickname agent-readers --query id -o tsv)
fi

OPERATORS_ID=$(az ad group list --display-name agent-operators --query "[0].id" -o tsv)
if [[ -z "$OPERATORS_ID" ]]; then
  echo "Creating group agent-operators..."
  OPERATORS_ID=$(az ad group create --display-name agent-operators --mail-nickname agent-operators --query id -o tsv)
fi

ADMINS_ID=$(az ad group list --display-name agent-admins --query "[0].id" -o tsv)
if [[ -z "$ADMINS_ID" ]]; then
  echo "Creating group agent-admins..."
  ADMINS_ID=$(az ad group create --display-name agent-admins --mail-nickname agent-admins --query id -o tsv)
fi

echo "Security Groups GUIDs:"
echo "  agent-readers:   $READERS_ID"
echo "  agent-operators: $OPERATORS_ID"
echo "  agent-admins:    $ADMINS_ID"

# 5. Require App Role assignment on the Enterprise App
echo "Ensuring service principal requires assignment..."
az rest --method PATCH \
  --uri "https://graph.microsoft.com/v1.0/servicePrincipals/${GATEWAY_SP_ID}" \
  --headers "Content-Type=application/json" \
  --body '{"appRoleAssignmentRequired": true}'

# Assign each security group to the enterprise app (default app role) if not already assigned
echo "Checking and assigning groups to the enterprise app..."
for G in "$READERS_ID" "$OPERATORS_ID" "$ADMINS_ID"; do
  EXISTING_ASSIGNMENT=$(az rest --method GET \
    --uri "https://graph.microsoft.com/v1.0/servicePrincipals/${GATEWAY_SP_ID}/appRoleAssignedTo" \
    --query "value[?principalId=='$G'].id | [0]" -o tsv)
  
  if [[ -z "$EXISTING_ASSIGNMENT" || "$EXISTING_ASSIGNMENT" == "null" ]]; then
    echo "Assigning group $G to app..."
    az rest --method POST \
      --uri "https://graph.microsoft.com/v1.0/servicePrincipals/${GATEWAY_SP_ID}/appRoleAssignedTo" \
      --headers "Content-Type=application/json" \
      --body "{\"principalId\":\"${G}\",\"resourceId\":\"${GATEWAY_SP_ID}\",\"appRoleId\":\"00000000-0000-0000-0000-000000000000\"}"
  else
    echo "Group $G is already assigned to the app (Assignment ID: $EXISTING_ASSIGNMENT)."
  fi
done

# 6. Resolve or Create optional Client App Registration (Agentic Sentry MCP Client)
echo "Resolving client app registration..."
CLIENT_APP_ID=$(az ad app list --display-name "Agentic Sentry MCP Client" --query "[0].appId" -o tsv)

if [[ -z "$CLIENT_APP_ID" ]]; then
  echo "Creating optional Client App for delegated token access..."
  CLIENT_APP_ID=$(az ad app create \
    --display-name "Agentic Sentry MCP Client" \
    --sign-in-audience AzureADMyOrg \
    --query appId -o tsv)
else
  echo "Found existing Client App ID: $CLIENT_APP_ID"
fi

CLIENT_OBJECT_ID=$(az ad app show --id "$CLIENT_APP_ID" --query id -o tsv)

# Check if permission is already added
HAS_PERMISSION=$(az ad app show --id "$CLIENT_APP_ID" \
  --query "requiredResourceAccess[?resourceAppId=='$GATEWAY_APP_ID'].resourceAccess[?id=='$SCOPE_ID']" -o tsv)

if [[ -z "$HAS_PERMISSION" ]]; then
  echo "Adding permission scope to Client App..."
  az ad app permission add \
    --id "$CLIENT_APP_ID" \
    --api "$GATEWAY_APP_ID" \
    --api-permissions "${SCOPE_ID}=Scope"
else
  echo "Client App already has permission scope assigned."
fi

echo "Requesting admin consent for Client App..."
az ad app permission admin-consent --id "$CLIENT_APP_ID" || {
  echo "Warning: Admin consent failed. You may need to grant it manually in the portal."
}

echo "=========================================================="
echo "Entra objects successfully verified/created!"
echo "=========================================================="
echo ""
echo "Gateway Env Config:"
echo "-------------------"
echo "OIDC_PROVIDERS=azure"
echo "AZURE_TENANT_ID=$AZURE_TENANT_ID"
echo "AZURE_CLIENT_ID=$GATEWAY_APP_ID"
echo ""
echo "OPA Bundle Overlay Config:"
echo "--------------------------"
echo "reader_groups: $READERS_ID"
echo "operator_groups: $OPERATORS_ID"
echo "admin_groups: $ADMINS_ID"
echo ""
echo "To fetch an access token using az CLI:"
echo "  export ENTRA_ACCESS_TOKEN=\$(az account get-access-token --resource api://$GATEWAY_APP_ID --query accessToken -o tsv)"
echo "=========================================================="
