package mcp.auth

default allow := false

# reason is resolved as a single rule with an else-chain so that conflicting
# assignments can never produce an evaluation error (which would 500 the gateway).
default reason := "Unauthorized tool execution"

# ponytail: read-only intent is inferred from tool-name prefixes/verbs — a naming
# heuristic that a hostile server could evade. Upgrade path: per-server tool
# manifests declaring read vs. write capability.
read_only_prefixes := ["get_", "list_", "search_", "read_", "view_"]

mutating_verbs := ["create", "delete", "update", "merge", "write", "push", "post", "patch"]

# ponytail: SQL safety is a keyword denylist on lowercased text; comments/encodings
# can fool it. Upgrade path: a real SQL parser/whitelist or a read-only DB connection.
sql_denylist := ["insert", "update", "delete", "drop", "alter", "create", "replace", "attach", "pragma", "vacuum", "truncate"]

# Entra security group object IDs — loaded from OPA data (data.mcp.auth.config.group_rbac).
# Empty sets = group RBAC inactive. Push tenant GUIDs via POST /admin/entra/sync-groups-to-opa.
_group_cfg := object.get(data.mcp.auth.config, "group_rbac", {})
reader_groups := {g | some g in object.get(_group_cfg, "reader_groups", [])}
operator_groups := {g | some g in object.get(_group_cfg, "operator_groups", [])}
admin_groups := {g | some g in object.get(_group_cfg, "admin_groups", [])}

# Baseline read tools (non-mutating); effective when v2 proxy forwards tools/call.
safe_tools := {
	"github": {"get_repo", "get_issue", "list_pull_requests"},
	"weather": {"get_forecast"},
	"microsoft.docs.mcp": {
		"microsoft_docs_search",
		"microsoft_docs_fetch",
		"microsoft_code_sample_search",
	},
}

# Operator workflows (scoped write). Admins bypass via is_admin.
operator_allowed_tools := {
	"github": {"create_pull_request", "create_issue"}, # open-pr
	"ard": {"register_host"}, # catalog-publish
	"resource_discovery": {"register_host"}, # catalog-publish (alias server_name)
}

group_rbac_active if {
	count(input.groups) > 0
}

member_of(set) if {
	some g in input.groups
	g in set
}

is_reader if {
	member_of(reader_groups)
}

is_operator if {
	member_of(operator_groups)
}

is_admin if {
	member_of(admin_groups)
}

has_read_tier if {
	is_reader
}

has_read_tier if {
	is_operator
}

has_read_tier if {
	is_admin
}

operator_tool_allowed if {
	is_operator
	operator_allowed_tools[input.server_name][input.tool_name]
}

is_mutating_tool if {
	contains_any_verb(input.tool_name, mutating_verbs)
}

# When JWT groups are present, ARD reads require reader, operator, or admin.
group_violation if {
	group_rbac_active
	input.server_name in {"resource_discovery", "ard"}
	ard_read_tools[input.tool_name]
	not has_read_tier
}

# Mutating tools: admins = all mutating; operators = operator_allowed_tools only.
group_violation if {
	group_rbac_active
	is_mutating_tool
	not is_admin
	not operator_tool_allowed
}

baseline_allow if {
	some prefix in read_only_prefixes
	startswith(input.tool_name, prefix)
}

baseline_allow if {
	not contains_any_verb(input.tool_name, mutating_verbs)
	safe_tools[input.server_name][_] == input.tool_name
}

# Operator role: scoped mutating tools only (see operator_allowed_tools).
baseline_allow if {
	operator_tool_allowed
}

# Admin role: all mutating tools (agent-admins).
baseline_allow if {
	is_admin
	is_mutating_tool
}

# ARD (Agentic Resource Discovery) — read-only discovery per ard-spec v0.9 draft.
# https://github.com/ards-project/ard-spec
# server_name: resource_discovery or ard (MCP wrapper around REST search/list/get)
ard_read_tools := {
	"search", # POST /search
	"explore", # POST /explore
	"list_agents", # GET /agents
	"list_resources",
	"get_resource",
	"get_catalog",
	"get_catalog_entry",
	"discover_resources",
	"search_resources",
	"list_endpoints",
	"get_endpoint",
}

baseline_allow if {
	input.server_name in {"resource_discovery", "ard"}
	ard_read_tools[input.tool_name]
}

baseline_allow if {
	input.server_name == "sqlite"
	input.tool_name == "execute_query"
	sql := lower(input.arguments.sql)
	startswith(sql, "select")
	not contains(sql, ";") # block stacked statements
	not contains_any_verb(sql, sql_denylist)
}

allow if {
	baseline_allow
	not group_violation
}

reason := "Irreversible action denied (Open Engine boundary)" if {
	oe_boundary_deny
} else := "Approval required (Open Engine boundary)" if {
	oe_boundary_approval
	allow
} else := "Approved" if {
	allow
} else := "Tool not in operator workflow allowlist" if {
	group_rbac_active
	is_mutating_tool
	is_operator
	not is_admin
	not operator_tool_allowed
} else := "Missing required security group membership" if {
	group_violation
} else := "ARD write operations denied by default" if {
	input.server_name in {"resource_discovery", "ard"}
	some prefix in ["register_", "publish_", "index_", "delete_", "update_", "create_"]
	startswith(input.tool_name, prefix)
}

contains_any_verb(str, list) if {
	some verb in list
	contains(str, verb)
}

# ── Open Engine action boundaries → tri-state verdict ─────────────────────────
# Maps the (previously advisory) Open Engine <boundaries> to a deterministic
# verdict. Matching is on snake_case tool-name TOKENS, not substrings, so a read
# like get_deployment_status is not misread as a "deploy". Applies where the
# surface is a named MCP tool; opaque shell strings are OE-2/native-hook territory.
# ponytail: token-name heuristic — a server could name a destructive tool benignly.
# Upgrade path: per-server tool manifests declaring action class (as for read_only).
oe_deny_tokens := {"delete", "credentials", "billing"}

oe_approval_tokens := {"publish", "email", "deploy"}

_tool_tokens := {t | some t in split(lower(input.tool_name), "_")}

# Irreversible (delete / change-credentials / change-billing) → hard deny.
#
# Admin carve-out (decided): admins bypass the Open Engine boundaries by role.
# CAVEAT — this is ROLE-based, not session-based: an agent running under an
# *admin* identity also bypasses. Run Open Engine agents under a dedicated
# NON-admin service identity, or layer session-scoping (an input.session.openengine
# flag) on top of this if agent-admins must still be constrained.
oe_boundary_deny if {
	not is_admin
	some t in _tool_tokens
	t in oe_deny_tokens
}

# Ask-first (publish / email / deploy) → require_approval. Admins bypass (carve-out).
oe_boundary_approval if {
	not is_admin
	some t in _tool_tokens
	t in oe_approval_tokens
}

# Tri-state verdict. deny wins; ask-first only downgrades an otherwise-allowed
# action (an RBAC-denied ask-first stays deny — fail closed). Default deny.
# The boolean `allow` below is kept populated for backward-compat during the
# staged migration (plan risk 10); retire it once all callers read `verdict`.
default verdict := "deny"

verdict := "deny" if {
	oe_boundary_deny
} else := "require_approval" if {
	oe_boundary_approval
	allow
} else := "allow" if {
	allow
}

decision := {
	"allow": allow,
	"verdict": verdict,
	"reason": reason,
}

# ── Native-plane OE-boundary decision (omnigent opa_delegate) ─────────────────
# Host/native tools (Bash, Write, Edit) and connector-native MCP tools are gated
# by the omnigent PreToolUse hook, NOT the Sentry MCP gateway. They have no MCP
# server allow-list entry, so they must NOT inherit `decision`'s
# `default verdict := "deny"` baseline (which would blanket-deny every Bash call).
# `oe_decision` defaults to ALLOW and denies/asks ONLY on the shared Open Engine
# boundary rules (oe_boundary_deny / oe_boundary_approval, including the admin
# carve-out). The full RBAC / allow-list verdict stays in `decision` for the
# gateway plane; both planes share the same OE boundary rules.
default oe_verdict := "allow"

oe_verdict := "deny" if {
	oe_boundary_deny
} else := "require_approval" if {
	oe_boundary_approval
}

oe_reason := "Irreversible action denied (Open Engine boundary)" if {
	oe_boundary_deny
} else := "Approval required (Open Engine boundary)" if {
	oe_boundary_approval
} else := "Allowed (no Open Engine boundary)"

oe_decision := {
	"verdict": oe_verdict,
	"reason": oe_reason,
}
