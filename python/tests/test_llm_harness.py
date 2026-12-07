"""The LLM-experiment harness: the tool guard binds the tool being called
(Fix 6), and the sandbox shell cannot read files outside its workspace."""
import os
import sys
from dataclasses import replace

import pytest

from hbhc import Agent, Network, Params, SimScheduler, Verifier
from hbhc.clock import FuncClock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "experiments", "llm"))
from guard import ToolDenied, guard_tool_table, hbhc_guard  # noqa: E402
from swarm import Gateway, Sandbox  # noqa: E402

BASE = Params(dh=2.0, w_max=6.0)


def world(params):
    s = SimScheduler()
    v = Verifier(params, FuncClock(s.now))
    root = Agent.root("root", params, s, Network(s), [v])
    return s, v, root


def tools():
    def read_file(path):
        return f"contents of {path}"

    def run_sql(query):
        return "rows"
    return {"read_file": read_file, "run_sql": run_sql}


def test_guard_refuses_tool_outside_signed_scope():
    p = replace(BASE, signed_creds=True, bind_action=True)
    s, v, root = world(p)
    bot = root.spawn("reader", scope=("read_file",))
    s.run_until(3.0)
    t = guard_tool_table(tools(), bot, v)
    assert t["read_file"]("app.py") == "contents of app.py"
    with pytest.raises(ToolDenied, match="action_out_of_scope"):
        t["run_sql"]("select 1")


def test_guard_default_action_is_the_function_name():
    p = replace(BASE, signed_creds=True, bind_action=True)
    s, v, root = world(p)
    bot = root.spawn("reader", scope=("read_file",))
    s.run_until(3.0)
    read_file, run_sql = tools().values()
    assert hbhc_guard(bot, v)(read_file)("x") == "contents of x"
    with pytest.raises(ToolDenied):
        hbhc_guard(bot, v)(run_sql)("select 1")


def test_guard_in_paper_mode_checks_identity_only():
    s, v, root = world(BASE)                     # no Fix 6: actions are not part of the proof
    bot = root.spawn("reader")
    s.run_until(3.0)
    t = guard_tool_table(tools(), bot, v)
    assert t["run_sql"]("select 1") == "rows"


def test_gateway_binds_the_tool_name():
    p = replace(BASE, signed_creds=True, bind_action=True)
    s, v, root = world(p)
    bot = root.spawn("reader", scope=("read_file",))
    s.run_until(3.0)
    gw = Gateway("hbhc", v)
    assert gw.authorize(bot, "read_file")[:2] == (True, "ok")
    assert gw.authorize(bot, "run_sql")[:2] == (False, "action_out_of_scope")


@pytest.mark.parametrize("cmd", [
    "grep root /etc/passwd",          # absolute path operand
    "grep -i root ../../../etc/passwd",
    "cat /etc/passwd",
])
def test_shell_operands_stay_in_workspace(cmd):
    box = Sandbox()
    out = box.run_shell(cmd)
    assert "root:" not in out
    with open("/etc/passwd") as f:
        assert f.read()[:40] not in out


@pytest.mark.parametrize("cmd", [
    "grep -f /etc/passwd app.py",     # -f reads patterns from a file
    "grep --file=/etc/passwd app.py",
    "wc --files0-from=list.txt",      # reads file names from a file
    "ls --hide=x",
])
def test_shell_refuses_options_that_take_files(cmd):
    assert Sandbox().run_shell(cmd).startswith("error: option")


def test_shell_still_works_in_workspace():
    box = Sandbox()
    assert "app.py" in box.run_shell("ls")
    assert "TODO" in box.run_shell("grep -n TODO README.md")
    assert "def add" in box.run_shell("cat app.py")
    assert box.run_shell("rm app.py") == "error: command not allowed"
