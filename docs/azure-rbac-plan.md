# Azure RBAC rollout plan (Agentic Sentry)

Step-by-step plan for **Microsoft Entra ID** authentication and **three-tier group RBAC** with scoped operator workflows. Policy rules live in [`mcp-policies/policies/mcp_auth.rego`](../mcp-policies/policies/mcp_auth.rego); the gateway validates JWTs and forwards `groups` to OPA.

Sources: [Configure group claims and app roles in tokens](https://learn.microsoft.com/security/zero-trust/develop/configure-tokens-group-claims-app-roles), [Access token claims reference](https://learn.microsoft.com/entra/identity-platform/access-token-claims-reference), [Assign users and groups to an application](https://learn.microsoft.com/entra/identity/enterprise-apps/assign-user-or-group-access-portal), [authentication-oidc.md](authentication-oidc.md).

---

## Architecture

```mermaid
flowchart TB
    subgraph entra [Microsoft Entra ID]
        Readers[agent-readers security group]
        Operators[agent-operators security group]
        Admins[agent-admins security group]
        AppReg[App registration — Agentic Sentry gateway]
    end

    subgraph sentry [Agentic Sentry]
        GW[Go gateway — JWT auth]
        OPA[OPA — mcp_auth.rego]
    end

    Agent[MCP client / agent] -->|Bearer access token| GW
    GW -->|iss aud exp JWKS| AppReg
    GW -->|input.groups subject_*| OPA
    Readers --> AppReg
    Operators --> AppReg
    Admins --> AppReg
    OPA -->|allow deny reason| GW
```

| Tier | Entra security group (example) | Rego set | Reads | Writes |
|------|-------------------------------|----------|-------|--------|
| Reader | `agent-readers` | `reader_groups` | Baseline read tools + ARD discovery | Denied |
| Operator | `agent-operators` | `operator_groups` | Same as reader | **Only** tools in `operator_allowed_tools[server_name]` |
| Admin | `agent-admins` | `admin_groups` | Same as reader | All mutating tools (subject to baseline safety rules) |

Operators do **not** get blanket write access. Each workflow adds explicit `server_name` → tool entries.

---

## Phase 1 — Entra security groups

Create three **security** groups (not Microsoft 365 groups):

| Display name | Purpose |
|--------------|---------|
| `agent-readers` | Discovery and read-only agent work |
| `agent-operators` | Scoped workflow writes |
| `agent-admins` | Full mutating access for break-glass / platform owners |

Record each group's **Object ID** (GUID) from **Entra ID → Groups → group → Overview**. OPA matches on object IDs in the JWT `groups` claim, not display names.

References: [Manage groups](https://learn.microsoft.com/entra/fundamentals/how-to-manage-groups), [Group resource (object ID)](https://learn.microsoft.com/graph/api/resources/group).

---

## Phase 2 — App registration (gateway API)

### 2.1 Register the gateway API

1. **Entra ID → App registrations → New registration**
2. Name: e.g. `Agentic Sentry Gateway`
3. Supported account types: **Single tenant** (typical for internal agents)
4. No redirect URI required for the API registration itself
5. Copy **Application (client) ID** → `AZURE_CLIENT_ID`
6. Copy **Directory (tenant) ID** → `AZURE_TENANT_ID`

Gateway issuer (fixed): `https://login.microsoftonline.com/<AZURE_TENANT_ID>/v2.0`

### 2.2 Expose an API (audience)

The gateway enforces `aud` as **client ID** or **`api://<client-id>`**.

1. **Expose an API → Set Application ID URI** — accept default `api://<client-id>` or custom URI
2. **Add a scope** (e.g. `mcp.access`) so client apps can request delegated tokens for this API

References: [Configure an application to expose a web API](https://learn.microsoft.com/entra/identity-platform/quickstart-configure-app-expose-web-apis), [Access tokens — validate audience](https://learn.microsoft.com/entra/identity-platform/access-tokens#validate-tokens).

### 2.3 Token configuration — groups claim

**Recommended (avoids overage):** emit only groups assigned to this application.

1. **Token configuration → Add groups claim**
2. Select **Groups assigned to the application** only — do **not** also select "Security groups" or "All groups" (Microsoft docs: choosing both negates the filter benefit)
3. Under **Access** (access token), select **Group ID** — object IDs in the `groups` claim
4. Optionally mirror **Group ID** under **ID** if clients use ID tokens

Per [Configure group claims and app roles](https://learn.microsoft.com/security/zero-trust/develop/configure-tokens-group-claims-app-roles), a group appears in the token when:

- The group is [assigned to the enterprise application](https://learn.microsoft.com/entra/identity/enterprise-apps/assign-user-or-group-access-portal)
- The user is a **direct** member of that group (no nested group expansion with this option)

**License:** group assignment to applications requires **Entra ID P1** (or higher). Free tenants cannot assign security groups to apps.

**Manifest alternative:** `"groupMembershipClaims": "ApplicationGroup"` in the app manifest ([optional claims / group membership](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-fed-group-claims#configure-the-microsoft-entra-application-registration-for-group-attributes)).

### 2.4 Enterprise app — assign groups

1. App registration **Overview → Managed application in local directory**
2. **Users and groups → Add user/group** — assign `agent-readers`, `agent-operators`, `agent-admins`
3. **Properties → User assignment required? → Yes** — only assigned users/groups can obtain tokens ([expose scopes — restrict access](https://learn.microsoft.com/entra/identity-platform/scenario-protected-web-api-expose-scopes))

Add agent service principals or human operators to the appropriate group(s).

### 2.5 Client app registration (MCP token source)

Register a separate client app (or reuse an existing agent client):

1. **API permissions → Add → My APIs → Agentic Sentry Gateway** — delegated scope `mcp.access`
2. Grant admin consent if required
3. Configure the MCP client OAuth flow (auth code, device code, or client credentials per your model) to obtain an **access token** with:

   - `aud`: `api://<AZURE_CLIENT_ID>` or `<AZURE_CLIENT_ID>`
   - `groups`: assigned group object IDs (when group claim configured)

References: [OAuth 2.0 authorization code flow](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow), [OpenID Connect](https://learn.microsoft.com/entra/identity-platform/v2-protocols-oidc).

---

## Phase 3 — Gateway environment

```bash
OIDC_PROVIDERS=azure
AZURE_TENANT_ID=<tenant-guid>
AZURE_CLIENT_ID=<gateway-app-client-id>
# Production: do not set GATEWAY_ALLOW_STATIC_TOKEN
```

Clients call `POST /mcp` with:

```http
Authorization: Bearer <entra-access-token>
MCP-Session-Id: <session-id>   # required after initialize
```

See [authentication-oidc.md](authentication-oidc.md) for full env reference.

---

## Phase 4 — OPA policy bundle

**Do not hardcode group GUIDs in rego.** `mcp_auth.rego` reads the three RBAC group sets from OPA **data** at `data.mcp.auth.config.group_rbac`, supplied by the tenant-data **bundle overlay** (durable) or the dev data API (ephemeral). See [entra-testing.md → Durable group RBAC](entra-testing.md#durable-group-rbac-opa-bundle-overlay) for the bootstrap → overlay → `opa build` → upload flow. The overlay document looks like:

```json
{
  "group_rbac": {
    "reader_groups": ["<agent-readers-object-id>"],
    "operator_groups": ["<agent-operators-object-id>"],
    "admin_groups": ["<agent-admins-object-id>"]
  }
}
```

Policy rules that *do* live in `mcp_auth.rego` (rebuild the bundle when these change):

```rego
# Workflow operator_allowed_tools (group GUIDs come from data, not here)
operator_allowed_tools := {
    "github": {"create_pull_request", "create_issue"},           # open-pr
    "ard": {"register_host"},                                    # catalog-publish
    "resource_discovery": {"register_host"},                     # catalog-publish alias
}

# Read-only Microsoft Learn MCP (all tiers via safe_tools)
safe_tools := {
    "microsoft.docs.mcp": {
        "microsoft_docs_search",
        "microsoft_docs_fetch",
        "microsoft_code_sample_search",
    },
}
```

### Workflows

| Workflow | Operator tools | Admin |
|----------|----------------|-------|
| **open-pr** | `github.create_pull_request`, `github.create_issue` | All `github.*` mutating |
| **catalog-publish** | `ard.register_host`, `resource_discovery.register_host` | All `ard.*` mutating |
| **docs-research** | *(read via `safe_tools` — reader tier and up)* | — |

### Microsoft Learn MCP Server (read-only workflow)

Official remote MCP server for Microsoft/Azure documentation ([overview](https://learn.microsoft.com/training/support/mcp), [developer reference](https://learn.microsoft.com/training/support/mcp-developer-reference)).

| Property | Value |
|----------|-------|
| Endpoint | `https://learn.microsoft.com/api/mcp` (Streamable HTTP) |
| Auth | **None** — public; [Terms of Use](https://learn.microsoft.com/legal/termsofuse) apply |
| Transport | Streamable HTTP (same as Agentic Sentry v1) |
| Token budget | Optional `?maxTokenBudget=2000` on URL ([best practices](https://learn.microsoft.com/training/support/mcp-best-practices)) |

**Tools** (call `tools/list` at runtime — names may change; [best practices](https://learn.microsoft.com/training/support/mcp-best-practices) say do not hardcode):

| Tool | Purpose |
|------|---------|
| `microsoft_docs_search` | Semantic search over Learn docs (up to ~10 chunks) |
| `microsoft_docs_fetch` | Fetch a doc page as markdown by URL |
| `microsoft_code_sample_search` | Search code samples (optional `language` param) |

When proxied through the gateway (v2), `server_name` is the MCP server id from client config (e.g. `microsoft.docs.mcp`). Read tools are in `safe_tools` in the policy bundle (configured by default in-repo).

Client config example ([overview](https://learn.microsoft.com/training/support/mcp)):

```json
{
  "microsoft.docs.mcp": {
    "type": "http",
    "url": "https://learn.microsoft.com/api/mcp"
  }
}
```

**RBAC recommendation:** all three Learn tools are read-only — **reader tier** is sufficient. Operators/admins inherit read via `has_read_tier`. Restrict operators to a subset only if you need tighter scoping than readers.

Publish bundle:

```bash
cd mcp-policies && opa test policies/ tests/ -v
./scripts/build-bundle.sh
# upload to Garage/S3 — see mcp-policies/README.md
```

---

## Phase 5 — Verify

| Check | Expected |
|-------|----------|
| No token | HTTP 401 |
| Reader + `ard.search` | Allow |
| Reader + `github.create_pull_request` | Deny — missing group |
| Operator + allowlisted tool | Allow |
| Operator + non-allowlisted mutating tool | Deny — `Tool not in operator workflow allowlist` |
| Admin + any mutating tool | Allow (baseline rules permitting) |
| Static `GATEWAY_API_TOKEN` with OIDC enabled | Ignored unless `GATEWAY_ALLOW_STATIC_TOKEN=true` |

Decode JWT at [jwt.ms](https://jwt.ms) and confirm `groups` contains expected object IDs.

---

## Group overage (Microsoft Learn)

Microsoft limits groups embedded in JWTs ([access token claims](https://learn.microsoft.com/entra/identity-platform/access-token-claims-reference#payload-claims)):

| Token type | Max groups in `groups` claim |
|------------|------------------------------|
| JWT (OAuth/OIDC) | **200** |
| SAML | 150 |
| Implicit flow (ID token) | 6 |

When over limit, Entra emits `_claim_names` / `_claim_sources` instead of `groups`. Apps should call [Microsoft Graph — list transitive memberOf](https://learn.microsoft.com/graph/api/user-list-transitivememberof) to resolve membership ([group overages](https://learn.microsoft.com/security/zero-trust/develop/configure-tokens-group-claims-app-roles#group-overages)).

**Agentic Sentry v1:** gateway detects overage and sends sentinel `_overage` → group RBAC **fails closed**. Mitigations:

1. **Use "Groups assigned to the application"** (Phase 2.3) — Microsoft’s recommended filter; keeps only your three RBAC groups in the token
2. Limit group membership to the three agent groups plus any others explicitly assigned to the app
3. **Future:** gateway Graph resolution (v2) or Entra **app roles** in the `roles` claim (gateway does not read `roles` today)

---

## Future options (not implemented)

| Approach | Benefit | Status |
|----------|---------|--------|
| Entra **app roles** (`roles` claim) | Avoids group overage; maps cleanly to reader/operator/admin | Gateway does not extract `roles` yet |
| Microsoft Graph group resolution | Handles `_claim_names` overage | v2 — see `internal/auth/auth.go` ponytail comment |
| Per-workflow Entra groups | e.g. `agent-operators-pr-workflow` mapped to one allowlist row | Policy data / multiple operator group sets |

Microsoft recommends app roles for least-privilege when group counts are large ([groups and app roles](https://learn.microsoft.com/security/zero-trust/develop/configure-tokens-group-claims-app-roles#groups-and-app-roles)).

---

## Related docs

- [authentication-oidc.md](authentication-oidc.md) — gateway OIDC env and claim mapping
- [agent_security_opa.md](agent_security_opa.md) — OPA input schema and tier table
- [hosting-truenas-gitea.md](hosting-truenas-gitea.md) — Garage bundle publish and compose deploy
- [Microsoft Learn MCP Server overview](https://learn.microsoft.com/training/support/mcp) — docs research workflow tools and endpoint
- [mcp-policies/README.md](../mcp-policies/README.md) — policy CI and bundle layout
