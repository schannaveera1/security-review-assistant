"""Passive-only policy: the reviewer never performs active testing.

The agent reviews documents and source code. It does not send requests to,
probe, scan, or exploit any running system. This is enforced in code at four
layers, so no prompt (or prompt injection in a reviewed repo) can change it:

1. Capability: agents only receive read-only repository tools; there is no
   network or execution tool, and review inputs have no "target system" field.
2. Startup check (orchestrator): before any work, every tool any agent can use
   must be on PASSIVE_TOOLS, or the review refuses to start.
3. Runtime: a model request for any other tool is blocked and logged as a
   policy event (see ``RepoToolBox.execute``).
4. Disclosure: prompts state the policy; every report records the testing mode
   and flags findings that would need live verification for an authorized human.
"""

from __future__ import annotations

# The only tools an agent may ever call. All read the cloned repository snapshot
# or scanner results already on disk; none can reach a running system.
PASSIVE_TOOLS: dict[str, str] = {
    "list_dir": "list files in the repository snapshot",
    "read_file": "read a file in the repository snapshot",
    "grep": "search file contents in the repository snapshot",
    "find_files": "find files by path pattern in the repository snapshot",
    "get_scanner_hits": "page through static-scanner results already collected",
}

TESTING_MODE = "passive"
TESTING_MODE_DESCRIPTION = (
    "Passive review only: documents and source code were analysed statically. "
    "No requests were sent to, and no tests were run against, any running system."
)
LIVE_VERIFICATION_NOTE = (
    "Exploitability was not confirmed by active testing. Findings that can only be proven against a running "
    "system should be verified by an authorized tester in a non-production environment."
)


class PolicyViolation(RuntimeError):
    """Raised when a review would expose a non-passive capability to an agent."""


def assert_passive_tools(tool_names) -> None:
    extra = sorted(set(tool_names) - set(PASSIVE_TOOLS))
    if extra:
        raise PolicyViolation(
            f"passive-only policy: refusing to start — tools outside the approved read-only set: {extra}. "
            "Active testing (probing or attacking running systems) is not permitted."
        )


def enforce_passive_only(emit=None) -> None:
    """Orchestrator startup check: every tool definition must be passive."""
    from ..tools.repo_tools import TOOL_DEFS

    assert_passive_tools(TOOL_DEFS.keys())
    if emit is not None:
        emit({"type": "policy", "policy": "passive_only", "status": "enforced",
              "allowed_tools": sorted(PASSIVE_TOOLS), "message": TESTING_MODE_DESCRIPTION})
