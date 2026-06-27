# Parity spike (plan risk 1 / Lane C critical-path de-risk).
#
# Ports two representative Omnigent Python policy builtins
# (omnigent/omnigent/policies/builtins/safety.py) to Rego and proves the verdict
# vocabularies map 1:1:
#
#     Python PolicyResponse["result"]   Rego verdict
#     ───────────────────────────────   ────────────
#     ALLOW                          →   allow
#     DENY                           →   deny
#     ASK                            →   require_approval
#
# The accompanying test (parity/safety_parity_test.rego) feeds a fixed input set
# and asserts the Rego verdict equals the verdict the Python builtin returns for
# the same event. Green spike → "Rego is authority" is safe to commit (OE-2).
package parity.safety

# ── ask_on_os_tools → require_approval on any file/shell tool ──────────────────
# Mirrors safety.py:ask_on_os_tools. The union below is the same six tool-name
# families that function ASKs on (sys_os_*, Claude/Codex native, Cursor, pi,
# Hermes, Goose, opencode). Non-tool-call events and non-OS tools → ALLOW.
os_tools := {
	# Omnigent sys_os_* MCP tools
	"sys_os_read", "sys_os_write", "sys_os_edit", "sys_os_shell",
	# Claude Code / Codex native
	"Bash", "Read", "Write", "Edit", "Glob", "Grep",
	# Cursor
	"Shell",
	# pi (lowercase)
	"read", "bash", "write", "edit",
	# Hermes
	"terminal", "execute_code", "read_file", "write_file", "search_files",
	# Goose
	"developer__shell", "developer__write", "developer__edit",
	"developer__text_editor", "developer__read_image", "developer__tree",
	# opencode categories
	"grep", "glob",
}

is_tool_call if input.type == "tool_call"

# ── max_tool_calls_per_session → deny over the limit ──────────────────────────
# Mirrors safety.py:max_tool_calls_per_session. Python defaults limit=100 and
# reads the running count from event["session_state"]["_policy_tool_call_count"].
_limit := object.get(input, "limit", 100)

_tool_call_count := object.get(object.get(input, "session_state", {}), "_policy_tool_call_count", 0)

over_limit if {
	is_tool_call
	_tool_call_count >= _limit
}

is_os_tool if {
	is_tool_call
	input.data.name in os_tools
}

# Tri-state verdict. deny (rate limit) wins over require_approval (OS tool ASK).
default verdict := "allow"

verdict := "deny" if {
	over_limit
} else := "require_approval" if {
	is_os_tool
}
