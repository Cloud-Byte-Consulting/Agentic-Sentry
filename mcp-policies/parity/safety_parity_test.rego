package parity.safety_test

import rego.v1

import data.parity.safety

# Each case pins a fixed event and the verdict the Omnigent Python builtin
# returns for it (safety.py), mapped ALLOW→allow / DENY→deny / ASK→require_approval.
# Identical verdicts here = the verdict model ports faithfully (plan risk 1).

# ask_on_os_tools: native shell tool → ASK → require_approval
test_parity_ask_native_bash if {
	safety.verdict with input as {
		"type": "tool_call",
		"data": {"name": "Bash", "arguments": {"command": "ls"}},
	} == "require_approval"
}

# ask_on_os_tools: Omnigent sys_os_* tool → ASK → require_approval
test_parity_ask_sys_os_shell if {
	safety.verdict with input as {
		"type": "tool_call",
		"data": {"name": "sys_os_shell", "arguments": {"command": "ls"}},
	} == "require_approval"
}

# ask_on_os_tools: non-OS tool → ALLOW → allow
test_parity_allow_non_os_tool if {
	safety.verdict with input as {
		"type": "tool_call",
		"data": {"name": "get_weather", "arguments": {}},
	} == "allow"
}

# ask_on_os_tools: non tool_call event → ALLOW → allow
test_parity_allow_non_tool_call if {
	safety.verdict with input as {
		"type": "request",
		"data": "hello",
	} == "allow"
}

# max_tool_calls_per_session: count at the limit → DENY → deny
test_parity_deny_over_limit if {
	safety.verdict with input as {
		"type": "tool_call",
		"data": {"name": "get_weather", "arguments": {}},
		"limit": 100,
		"session_state": {"_policy_tool_call_count": 100},
	} == "deny"
}

# under the limit, non-OS tool → ALLOW → allow
test_parity_allow_under_limit if {
	safety.verdict with input as {
		"type": "tool_call",
		"data": {"name": "get_weather", "arguments": {}},
		"limit": 100,
		"session_state": {"_policy_tool_call_count": 5},
	} == "allow"
}

# Precedence: a DENY (rate limit) outranks an ASK (OS tool), as a Python DENY
# short-circuits an attached ASK policy.
test_parity_deny_wins_over_ask if {
	safety.verdict with input as {
		"type": "tool_call",
		"data": {"name": "Bash", "arguments": {"command": "ls"}},
		"limit": 100,
		"session_state": {"_policy_tool_call_count": 100},
	} == "deny"
}
