"""CLI output helpers."""

from reviewer.cli import _notes_preview


def test_notes_preview_shows_first_conclusion():
    notes = ("### Working Notes\n\n**Evidence relied on:**\n- Personas: [PRD-2]\n\n**Conclusions:**\n"
             "- **User Roles:** Four roles are identified.\n- more\n\n**Doubts:**\n- none")
    assert _notes_preview(notes) == "User Roles: Four roles are identified."


def test_notes_preview_without_sections_skips_headings_and_markup():
    notes = "### Working Notes\n\n---\n- **Evidence:** app/routes/auth.py:31 returns the reset token.\n- more"
    assert _notes_preview(notes) == "Evidence: app/routes/auth.py:31 returns the reset token."
    assert _notes_preview("# Notes\n\n") == "(empty)"
    assert _notes_preview("x" * 200).endswith("…") and len(_notes_preview("x" * 200)) == 161


def test_thinking_is_previewed_by_default_and_printed_in_full_on_request(capsys):
    from reviewer.cli import _print_event

    ev = {"type": "thinking", "agent": "code_scan", "text": "### Plan\nCheck the reset flow first.\nThen the debug routes."}
    _print_event(ev)
    short = capsys.readouterr().err
    assert "💭 code_scan thinking (" in short and "Check the reset flow first." in short and "debug routes" not in short
    _print_event(ev, show_thinking=True)
    full = capsys.readouterr().err
    assert "Check the reset flow first." in full and "Then the debug routes." in full


def test_reasoning_log_keeps_thinking_and_notes_only(tmp_path):
    from reviewer.cli import _ReasoningLog

    log = _ReasoningLog(tmp_path / "reasoning.md")
    log.add({"type": "thinking", "agent": "architecture", "step": 2, "text": "Look at app/__init__.py."})
    log.add({"type": "tool_call", "agent": "architecture", "tool": "read_file", "args": {}})
    log.add({"type": "notes", "agent": "prd", "text": "Conclusions:\n- Four roles."})
    log.close()
    md = (tmp_path / "reasoning.md").read_text()
    assert "## architecture — 💭 Thinking · step 2" in md and "Look at app/__init__.py." in md
    assert "## prd — 📝 Working notes" in md and "read_file" not in md
