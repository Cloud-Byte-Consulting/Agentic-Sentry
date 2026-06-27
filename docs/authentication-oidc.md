# Gateway OIDC Authentication

The Agentic Sentry gateway validates `Authorization: Bearer <jwt>` against one or more configured OpenID Connect providers. Static `GATEWAY_API_TOKEN` remains available as an optional dev fallback when set alongside OIDC.

**Model:** OPA defines what can happen; the gateway resolves user/agent identity and **security group membership** from the IdP token, then forwards that context to OPA for authorization.

---

## Architecture

```mermaid
flowchart LR
    JWT[JWT from IdP] --> Gateway
    Gateway --> Validate[Validate iss aud exp JWKS]
    Validate --> ExtractGroups[Extract provider and groups]
    ExtractGroups --> OPAInput[OPA input subject and groups]
    OPAInput --> OPA[OPA Rego decision]
    OPA --> Result[allow or deny]
```

```mermaid
sequenceDiagram
    participant Client as MCP Client
    participant IdP as OIDC IdP
    participant GW as Gateway
    participant OPA as OPA Rego

    Client->>IdP: OAuth / OIDC token request
    IdP-->>Client: JWT with sub email groups
    Client->>GW: tools/call + Bearer JWT
    GW->>GW: Validate JWT via JWKS iss aud exp
    Note over GW: Map issuer to provider extract groups claim
    GW->>OPA: input server_name tool_name provider groups subject_*
    OPA-->>GW: allow and reason
    alt allowed
        GW-->>Client: tool result or v2 proxy
    else denied
        GW-->>Client: JSON-RPC error
    end
```

1. **Gateway** validates the JWT signature and standard claims.
2. **Gateway** maps the token issuer to a configured provider (`azure`, `google`, `aws`, `okta`, `generic`) and extracts **groups** using provider-specific claim names.
3. **OPA** evaluates tool rules plus group-based RBAC (see [`mcp-policies/policies/mcp_auth.rego`](../mcp-policies/policies/mcp_auth.rego)).

When the client uses static `GATEWAY_API_TOKEN` (no JWT), `subject_*`, `provider`, and `groups` are omitted from OPA input and baseline tool rules apply without group RBAC.

---

## Quick reference

| Variable | Required when | Purpose |
|----------|---------------|---------|
| `OIDC_PROVIDERS` | OIDC mode | Comma-separated list: `azure`, `google`, `aws`, `generic`, `okta` (order = issuer match priority) |
| `GATEWAY_API_TOKEN` | No OIDC providers | Static bearer / `X-API-Key` (dev) |
| `AZURE_TENANT_ID` | `azure` in list | Entra tenant GUID |
| `AZURE_CLIENT_ID` | `azure` in list | App registration client ID (audience — required so `aud` is enforced) |
| `GOOGLE_CLIENT_ID` | `google` in list | OAuth client ID (audience) |
| `AWS_OIDC_ISSUER` | `aws` in list | Cognito user pool issuer URL |
| `AWS_OIDC_CLIENT_ID` | `aws` in list | Cognito app client ID |
| `OIDC_ISSUER` | `generic` in list | Issuer URL (discovery at `/.well-known/openid-configuration`) |
| `OIDC_CLIENT_ID` | `generic` in list | Expected audience |
| `OIDC_JWKS_URL` | optional | Override JWKS URL |
| `OIDC_GROUPS_CLAIM` | optional | Generic provider groups claim name (default `groups`) |
| `OKTA_DOMAIN` | `okta` in list | e.g. `dev-123.okta.com` |
| `OKTA_CLIENT_ID` | `okta` in list | Okta app client ID |
| `OKTA_AUTH_SERVER` | optional | Authorization server ID (default `default`) |

**Behavior**

- No `OIDC_PROVIDERS`: gateway requires valid `GATEWAY_API_TOKEN` only.
- With `OIDC_PROVIDERS`: valid JWT required; invalid JWT → HTTP 401. The static `GATEWAY_API_TOKEN` is **ignored** (logged warning) so it cannot bypass OIDC + RBAC, unless `GATEWAY_ALLOW_STATIC_TOKEN=true` is explicitly set.
- Issuer and JWKS URLs must be `https` (loopback hosts excepted).
- JWKS fetched at startup (and refreshed by keyfunc); issuer matched from token `iss` claim; `exp` (required), signature, and `aud` (always configured per provider) validated.

Validated JWT fields forwarded to OPA on `tools/call`: `subject_id`, `subject_email`, `provider`, `groups`.

---

## Group claim mapping (gateway)

| Provider | JWT claim | Values |
|----------|-----------|--------|
| `azure` | `groups` | Entra **security group object IDs** (GUIDs) |
| `google` | `groups` | Only if Workspace admin maps groups into token (often empty) |
| `aws` | `cognito:groups` | Cognito user pool group names |
| `okta` | `groups` | Okta group names (per authorization server groups claim filter) |
| `generic` | `OIDC_GROUPS_CLAIM` or `groups` | IdP-specific |

**Azure overage:** When a user belongs to many groups, Entra may omit the `groups` claim and instead emit `_claim_names` / `_claim_sources` pointing at Microsoft Graph. v1 does not resolve overage; configure group filters or use app roles for large memberships. See [Microsoft Entra ID tokens — groups claim](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference#groups-claim).

---

## Example OPA input (JWT auth)

```json
{
  "input": {
    "server_name": "ard",
    "tool_name": "search",
    "arguments": {"query": {"text": "weather mcp"}},
    "subject_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    "subject_email": "agent@contoso.com",
    "provider": "azure",
    "groups": [
      "11111111-1111-1111-1111-111111111111",
      "22222222-2222-2222-2222-222222222222"
    ]
  }
}
```

Allowed group IDs are **not** hardcoded in Rego. `mcp_auth.rego` reads `reader_groups` / `operator_groups` / `admin_groups` from OPA **data** at `data.mcp.auth.config.group_rbac`, supplied by the tenant-data bundle overlay (durable) or the dev data API (ephemeral). See [entra-testing.md → Durable group RBAC](entra-testing.md#durable-group-rbac-opa-bundle-overlay).

### Three-tier group RBAC (Azure)

| Entra group (example name) | Rego set | Access |
|----------------------------|----------|--------|
| `agent-readers` | `reader_groups` | Read-only baseline + ARD discovery reads |
| `agent-operators` | `operator_groups` | Scoped writes only — tools listed in `operator_allowed_tools` per `server_name` |
| `agent-admins` | `admin_groups` | All mutating tools + reads |

When `groups` is **empty or omitted** from the JWT, group RBAC is **inactive** — baseline tool rules apply (Phase A local testing; see [entra-testing.md](entra-testing.md)). When `groups` is non-empty in the JWT, group rules apply on top of baseline tool rules. Operators do **not** get blanket write access; the per-workflow tool allowlist *does* live in `mcp_auth.rego` (rebuild the bundle to change it) — for example:

```rego
operator_allowed_tools := {
    "github": {"create_pull_request", "create_issue"},
    "ard": {"register_host"},
    "resource_discovery": {"register_host"},
}
```

The `*_groups` sets themselves hold Entra **security group object IDs** (GUIDs) and come from OPA data, never rego (see above). Use object IDs, not display names.

---

## 1. Azure Entra ID (primary)

Full rollout checklist (groups, token config, scoped workflows, overage mitigations): **[azure-rbac-plan.md](azure-rbac-plan.md)**.

### App registration (sign-in + groups in token)

1. **App registration** — Azure Portal → Microsoft Entra ID → App registrations → New registration.
2. Note **Application (client) ID** → `AZURE_CLIENT_ID`.
3. Note **Directory (tenant) ID** → `AZURE_TENANT_ID`.
4. Under **Authentication**, add platform as needed (SPA / native for MCP clients obtaining tokens).
5. Under **Token configuration** → **Add groups claim** → select **Groups assigned to the application** and **Group ID** under **Access** (recommended — avoids [group overage](https://learn.microsoft.com/entra/identity-platform/access-token-claims-reference#payload-claims); requires Entra ID P1). See [azure-rbac-plan.md](azure-rbac-plan.md) Phase 2.
6. Assign users/agents to [Entra security groups](https://learn.microsoft.com/en-us/entra/identity/fundamentals/how-to-manage-groups) whose object IDs you reference in OPA policy.
7. Expose or request scopes your MCP client uses (e.g. `openid`, `profile`, `email`).

```bash
OIDC_PROVIDERS=azure
AZURE_TENANT_ID=<tenant-guid>
AZURE_CLIENT_ID=<app-client-id>
```

Issuer: `https://login.microsoftonline.com/<AZURE_TENANT_ID>/v2.0`

Clients send access tokens (or ID tokens where appropriate) as `Authorization: Bearer <token>`.

---

## 2. Google

Google does not include Workspace groups in tokens by default.

1. Google Cloud Console → APIs & Services → Credentials → Create OAuth client ID.
2. Set **Authorized redirect URIs** for your MCP client OAuth flow.
3. Copy client ID → `GOOGLE_CLIENT_ID`.
4. **Workspace admin:** configure OIDC custom claims or a pre-token issuance hook to add a `groups` claim (group email or ID) for RBAC.

```bash
OIDC_PROVIDERS=google
GOOGLE_CLIENT_ID=<client-id>.apps.googleusercontent.com
```

Issuer: `https://accounts.google.com`

---

## 3. AWS Cognito User Pool

**Supported:** Amazon Cognito **User Pool** OIDC (JWT from hosted UI / app client).

**Not supported in v1:** IAM Identity Center — it issues tokens via a different trust model; use Cognito or generic OIDC if you need AWS-native IdP.

1. Cognito → User pools → your pool → **Groups** — create groups (names appear in `cognito:groups`).
2. Assign users to groups.
3. **App integration** → App client → note issuer and client ID.

```bash
OIDC_PROVIDERS=aws
AWS_OIDC_ISSUER=https://cognito-idp.us-east-1.amazonaws.com/us-east-1_XXXXXXXXX
AWS_OIDC_CLIENT_ID=<app-client-id>
```

---

## 4. Generic OpenID Connect

Any IdP with standard OIDC discovery:

```bash
OIDC_PROVIDERS=generic
OIDC_ISSUER=https://idp.example.com/realms/myrealm
OIDC_CLIENT_ID=<client-id>
OIDC_GROUPS_CLAIM=groups   # override if your IdP uses another claim name
# OIDC_JWKS_URL=https://idp.example.com/.../certs   # if discovery blocked
```

---

## 5. Okta

1. Okta Admin → Applications → Create App Integration (OIDC).
2. Note **Client ID** → `OKTA_CLIENT_ID`.
3. Domain → `OKTA_DOMAIN` (e.g. `dev-123.okta.com`).
4. Authorization server → **Claims** → add **groups** claim with a filter (e.g. matches regex `.*`).
5. Assign users to Okta groups referenced in OPA policy.

```bash
OIDC_PROVIDERS=okta
OKTA_DOMAIN=dev-123.okta.com
OKTA_CLIENT_ID=<client-id>
OKTA_AUTH_SERVER=default
```

Issuer: `https://<OKTA_DOMAIN>/oauth2/<OKTA_AUTH_SERVER>`

---

## Multi-provider example

```bash
OIDC_PROVIDERS=azure,google
AZURE_TENANT_ID=...
AZURE_CLIENT_ID=...
GOOGLE_CLIENT_ID=...
# GATEWAY_API_TOKEN=...   # optional dev fallback
```

Gateway matches token `iss` to the first configured provider in list order.

---

## MCP client configuration

```json
{
  "mcpServers": {
    "agentic-sentry": {
      "url": "https://gateway.example.com/mcp",
      "headers": {
        "Authorization": "Bearer <access-token-from-idp>"
      }
    }
  }
}
```

Obtain tokens via your IdP OAuth/OIDC flow (device code, auth code, client credentials — per your security model).

---

## See also

- [Entra testing guide](entra-testing.md) — Phase A/B smoke checklists and `smoke-entra.sh`
- [Azure RBAC rollout plan](azure-rbac-plan.md) — three-tier groups, scoped operator workflows, Microsoft Learn references
- [Microsoft Entra security groups](https://learn.microsoft.com/en-us/entra/identity/fundamentals/how-to-manage-groups)
- [production.md](production.md) — auth matrix and failure modes
- [architecture.md](architecture.md) — trust boundary
- [agent_security_opa.md](agent_security_opa.md) — OPA input schema and group RBAC
