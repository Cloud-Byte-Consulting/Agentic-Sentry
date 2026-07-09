# Policy source moved

Agentic Sentry no longer owns or vendors an independently editable Rego policy.
The canonical source, tests, financial scenario data, and release workflow live
in [`Cloud-Byte-Consulting/agentos-policy`](https://github.com/Cloud-Byte-Consulting/agentos-policy).

The exact consumer revision and policy digest are recorded in
[`../agentos-policy.lock`](../agentos-policy.lock). Local Compose mounts a clone
of that repository directly. Gitea CI checks out the locked revision and rejects
revision or digest drift before running the canonical verification suite.

To update the policy dependency:

1. Tag and publish a verified `agentos-policy` release.
2. Update `agentos-policy.lock` to the release commit and digest.
3. Run `scripts/verify-agentos-policy-pin.sh /path/to/agentos-policy`.
4. Run the Sentry gateway tests and the AgentOS demo examiner flow.
