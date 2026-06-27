package mcp.auth_test

import rego.v1

import data.mcp.auth

test_allow_read_prefix if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "list_pull_requests",
		"arguments": {},
	} == {
		"allow": true,
		"verdict": "allow",
		"reason": "Approved",
	}
}

test_deny_mutating_tool if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "create_pull_request",
		"arguments": {"title": "test"},
	} == {
		"allow": false,
		"verdict": "deny",
		"reason": "Unauthorized tool execution",
	}
}

test_allow_safe_listed_tool if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "get_repo",
		"arguments": {},
	} == {
		"allow": true,
		"verdict": "allow",
		"reason": "Approved",
	}
}

test_allow_select_query if {
	auth.decision with input as {
		"server_name": "sqlite",
		"tool_name": "execute_query",
		"arguments": {"sql": "SELECT id FROM users"},
	} == {
		"allow": true,
		"verdict": "allow",
		"reason": "Approved",
	}
}

test_deny_insert_query if {
	auth.decision with input as {
		"server_name": "sqlite",
		"tool_name": "execute_query",
		"arguments": {"sql": "SELECT 1; INSERT INTO users VALUES (1)"},
	} == {
		"allow": false,
		"verdict": "deny",
		"reason": "Unauthorized tool execution",
	}
}

test_allow_resource_discovery_search if {
	auth.decision with input as {
		"server_name": "ard",
		"tool_name": "search",
		"arguments": {"query": {"text": "weather mcp"}},
	} == {
		"allow": true,
		"verdict": "allow",
		"reason": "Approved",
	}
}

test_allow_resource_discovery_list if {
	auth.decision with input as {
		"server_name": "resource_discovery",
		"tool_name": "list_resources",
		"arguments": {},
	} == {
		"allow": true,
		"verdict": "allow",
		"reason": "Approved",
	}
}

test_deny_resource_discovery_publish if {
	auth.decision with input as {
		"server_name": "ard",
		"tool_name": "publish_manifest",
		"arguments": {},
	} == {
		"allow": false,
		"verdict": "deny",
		"reason": "ARD write operations denied by default",
	}
}

test_deny_resource_discovery_register if {
	auth.decision with input as {
		"server_name": "resource_discovery",
		"tool_name": "register_host",
		"arguments": {"hostname": "new-host"},
	} == {
		"allow": false,
		"verdict": "deny",
		"reason": "ARD write operations denied by default",
	}
}

test_allow_operator_ard_register_host_workflow if {
	auth.decision with input as {
		"server_name": "ard",
		"tool_name": "register_host",
		"arguments": {"hostname": "new-host"},
		"provider": "azure",
		"groups": ["agentic_operators"],
	}
		with data.mcp.auth.operator_groups as {"agentic_operators"} == {
			"allow": true,
			"verdict": "allow",
			"reason": "Approved",
		}
}

test_deny_operator_ard_publish_not_in_workflow if {
	auth.decision with input as {
		"server_name": "ard",
		"tool_name": "publish_manifest",
		"arguments": {},
		"provider": "azure",
		"groups": ["agentic_operators"],
	}
		with data.mcp.auth.operator_groups as {"agentic_operators"} == {
			"allow": false,
			"verdict": "deny",
			"reason": "ARD write operations denied by default",
		}
}

test_allow_microsoft_learn_docs_search if {
	auth.decision with input as {
		"server_name": "microsoft.docs.mcp",
		"tool_name": "microsoft_docs_search",
		"arguments": {"query": "entra groups claim"},
	} == {
		"allow": true,
		"verdict": "allow",
		"reason": "Approved",
	}
}

test_allow_microsoft_learn_with_reader_group if {
	auth.decision with input as {
		"server_name": "microsoft.docs.mcp",
		"tool_name": "microsoft_docs_fetch",
		"arguments": {"url": "https://learn.microsoft.com/entra/identity-platform/access-tokens"},
		"provider": "azure",
		"groups": ["agentic_readers"],
	}
		with data.mcp.auth.reader_groups as {"agentic_readers"} == {
			"allow": true,
			"verdict": "allow",
			"reason": "Approved",
		}
}

test_allow_ard_search_with_reader_group if {
	auth.decision with input as {
		"server_name": "ard",
		"tool_name": "search",
		"arguments": {"query": {"text": "weather mcp"}},
		"provider": "azure",
		"groups": ["agentic_readers"],
	}
		with data.mcp.auth.reader_groups as {"agentic_readers"} == {
			"allow": true,
			"verdict": "allow",
			"reason": "Approved",
		}
}

test_deny_ard_search_without_reader_group if {
	auth.decision with input as {
		"server_name": "ard",
		"tool_name": "search",
		"arguments": {"query": {"text": "weather mcp"}},
		"provider": "azure",
		"groups": ["unrelated-group"],
	}
		with data.mcp.auth.reader_groups as {"agentic_readers"} == {
			"allow": false,
			"verdict": "deny",
			"reason": "Missing required security group membership",
		}
}

test_deny_mutating_without_operator_group if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "create_pull_request",
		"arguments": {"title": "test"},
		"provider": "azure",
		"groups": ["agentic_readers"],
	}
		with data.mcp.auth.reader_groups as {"agentic_readers"} == {
			"allow": false,
			"verdict": "deny",
			"reason": "Missing required security group membership",
		}
}

test_deny_mutating_operator_not_in_workflow if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "delete_repository",
		"arguments": {},
		"provider": "azure",
		"groups": ["agentic_operators"],
	}
		with data.mcp.auth.operator_groups as {"agentic_operators"} == {
			"allow": false,
			"verdict": "deny",
			"reason": "Irreversible action denied (Open Engine boundary)",
		}
}

test_allow_github_pr_workflow_default_allowlist if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "create_pull_request",
		"arguments": {"title": "test"},
		"provider": "azure",
		"groups": ["agentic_operators"],
	}
		with data.mcp.auth.operator_groups as {"agentic_operators"} == {
			"allow": true,
			"verdict": "allow",
			"reason": "Approved",
		}
}

test_deny_github_merge_operator_default_allowlist if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "merge_pull_request",
		"arguments": {},
		"provider": "azure",
		"groups": ["agentic_operators"],
	}
		with data.mcp.auth.operator_groups as {"agentic_operators"} == {
			"allow": false,
			"verdict": "deny",
			"reason": "Tool not in operator workflow allowlist",
		}
}

test_allow_mutating_operator_with_allowlisted_tool if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "create_pull_request",
		"arguments": {"title": "test"},
		"provider": "azure",
		"groups": ["agentic_operators"],
	}
		with data.mcp.auth.operator_groups as {"agentic_operators"}
		with data.mcp.auth.operator_allowed_tools as {"github": {"create_pull_request"}} == {
			"allow": true,
			"verdict": "allow",
			"reason": "Approved",
		}
}

# delete_repository for an admin: admin carve-out (decided) — admins BYPASS the
# Open Engine irreversible-action boundary by role, so verdict stays "allow".
# (Non-admin delete still denies — see test_oe_deny_delete_named_tool.)
test_admin_bypasses_oe_delete_boundary if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "delete_repository",
		"arguments": {},
		"provider": "azure",
		"groups": ["agent-admins"],
	}
		with data.mcp.auth.admin_groups as {"agent-admins"} == {
			"allow": true,
			"verdict": "allow",
			"reason": "Approved",
		}
}

test_allow_ard_search_with_admin_group if {
	auth.decision with input as {
		"server_name": "ard",
		"tool_name": "search",
		"arguments": {"query": {"text": "weather mcp"}},
		"provider": "azure",
		"groups": ["agent-admins"],
	}
		with data.mcp.auth.admin_groups as {"agent-admins"} == {
			"allow": true,
			"verdict": "allow",
			"reason": "Approved",
		}
}

test_deny_mutating_reader_even_with_operator_allowlist if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "create_pull_request",
		"arguments": {"title": "test"},
		"provider": "azure",
		"groups": ["agentic_readers"],
	}
		with data.mcp.auth.reader_groups as {"agentic_readers"}
		with data.mcp.auth.operator_allowed_tools as {"github": {"create_pull_request"}} == {
			"allow": false,
			"verdict": "deny",
			"reason": "Missing required security group membership",
		}
}

# With JWT groups present but the operator/reader sets empty (default), an ARD
# read fails closed even for a would-be reader group.
test_deny_ard_read_empty_reader_groups if {
	auth.decision with input as {
		"server_name": "ard",
		"tool_name": "search",
		"arguments": {"query": {"text": "weather mcp"}},
		"provider": "azure",
		"groups": ["agentic_readers"],
	}
		with data.mcp.auth.reader_groups as set()
		with data.mcp.auth.operator_groups as set()
		with data.mcp.auth.admin_groups as set() == {
			"allow": false,
			"verdict": "deny",
			"reason": "Missing required security group membership",
		}
}

# Durable path: group sets come from the OPA bundle data document
# (data.mcp.auth.config.group_rbac), the tenant-data overlay — not hardcoded
# rego. This exercises the object.get wiring in mcp_auth.rego end-to-end.
test_reader_group_loaded_from_config_data if {
	auth.decision with input as {
		"server_name": "ard",
		"tool_name": "search",
		"arguments": {"query": {"text": "weather mcp"}},
		"provider": "azure",
		"groups": ["00000000-0000-0000-0000-00000000aaaa"],
	}
		with data.mcp.auth.config as {"group_rbac": {
			"reader_groups": ["00000000-0000-0000-0000-00000000aaaa"],
			"operator_groups": [],
			"admin_groups": [],
		}} == {
			"allow": true,
			"verdict": "allow",
			"reason": "Approved",
		}
}

test_deny_stacked_select_query if {
	auth.decision with input as {
		"server_name": "sqlite",
		"tool_name": "execute_query",
		"arguments": {"sql": "SELECT 1; DROP TABLE users"},
	} == {
		"allow": false,
		"verdict": "deny",
		"reason": "Unauthorized tool execution",
	}
}

# ── Open Engine boundary verdicts ─────────────────────────────────────────────
# delete / change-credentials / change-billing → deny (irreversible, unconditional).
# publish / email / deploy → require_approval, but only when the action otherwise
# passes RBAC; an RBAC-denied ask-first action stays deny (fail closed).

test_oe_deny_delete_named_tool if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "delete_repository",
		"arguments": {},
	} == {
		"allow": false,
		"verdict": "deny",
		"reason": "Irreversible action denied (Open Engine boundary)",
	}
}

test_oe_deny_change_credentials if {
	auth.decision with input as {
		"server_name": "ops",
		"tool_name": "rotate_credentials",
		"arguments": {},
	} == {
		"allow": false,
		"verdict": "deny",
		"reason": "Irreversible action denied (Open Engine boundary)",
	}
}

test_oe_deny_change_billing if {
	auth.decision with input as {
		"server_name": "ops",
		"tool_name": "change_billing",
		"arguments": {},
	} == {
		"allow": false,
		"verdict": "deny",
		"reason": "Irreversible action denied (Open Engine boundary)",
	}
}

# Ask-first publish that passes RBAC (operator allowlisted) → require_approval.
test_oe_require_approval_publish if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "publish_release",
		"arguments": {},
		"provider": "azure",
		"groups": ["agentic_operators"],
	}
		with data.mcp.auth.operator_groups as {"agentic_operators"}
		with data.mcp.auth.operator_allowed_tools as {"github": {"publish_release"}} == {
			"allow": true,
			"verdict": "require_approval",
			"reason": "Approval required (Open Engine boundary)",
		}
}

test_oe_require_approval_deploy if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "deploy_service",
		"arguments": {},
		"provider": "azure",
		"groups": ["agentic_operators"],
	}
		with data.mcp.auth.operator_groups as {"agentic_operators"}
		with data.mcp.auth.operator_allowed_tools as {"github": {"deploy_service"}} == {
			"allow": true,
			"verdict": "require_approval",
			"reason": "Approval required (Open Engine boundary)",
		}
}

test_oe_require_approval_email if {
	auth.decision with input as {
		"server_name": "gmail",
		"tool_name": "send_email",
		"arguments": {},
		"provider": "azure",
		"groups": ["agentic_operators"],
	}
		with data.mcp.auth.operator_groups as {"agentic_operators"}
		with data.mcp.auth.operator_allowed_tools as {"gmail": {"send_email"}} == {
			"allow": true,
			"verdict": "require_approval",
			"reason": "Approval required (Open Engine boundary)",
		}
}

# Token (not substring) matching: a read like get_deployment_status must NOT be
# misclassified as a "deploy" boundary.
test_oe_read_not_misclassified_as_deploy if {
	auth.decision with input as {
		"server_name": "github",
		"tool_name": "get_deployment_status",
		"arguments": {},
	} == {
		"allow": true,
		"verdict": "allow",
		"reason": "Approved",
	}
}

# ── oe_decision: native-plane verdict (default ALLOW + OE boundaries only) ─────

# Host-native tool (no MCP allow-list entry): oe_decision ALLOWS it, unlike the
# gateway `decision` which would default-deny server_name "native".
test_oe_decision_allows_host_tool if {
	auth.oe_decision with input as {
		"server_name": "native",
		"tool_name": "Bash",
		"arguments": {},
	} == {
		"verdict": "allow",
		"reason": "Allowed (no Open Engine boundary)",
	}
}

# Irreversible boundary still denies on the native plane.
test_oe_decision_denies_delete if {
	auth.oe_decision with input as {
		"server_name": "github",
		"tool_name": "delete_repository",
		"arguments": {},
	} == {
		"verdict": "deny",
		"reason": "Irreversible action denied (Open Engine boundary)",
	}
}

# Ask-first boundary → require_approval on the native plane.
test_oe_decision_require_approval_publish if {
	auth.oe_decision with input as {
		"server_name": "github",
		"tool_name": "publish_release",
		"arguments": {},
	} == {
		"verdict": "require_approval",
		"reason": "Approval required (Open Engine boundary)",
	}
}

# Admin carve-out applies to oe_decision too: admin delete → allow.
test_oe_decision_admin_bypasses_delete if {
	auth.oe_decision with input as {
		"server_name": "github",
		"tool_name": "delete_repository",
		"arguments": {},
		"groups": ["agent-admins"],
	}
		with data.mcp.auth.admin_groups as {"agent-admins"} == {
			"verdict": "allow",
			"reason": "Allowed (no Open Engine boundary)",
		}
}
