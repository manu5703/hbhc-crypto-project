"""Framework integration: put an HBHC check in front of every tool call.

The paper reports 14-18 lines of integration across LangChain-, CrewAI- and
OpenAI-SDK-style agents. The core is `hbhc_guard`; each style needs only a
couple of lines on top of it. Nothing here imports those frameworks.
"""
from __future__ import annotations

import functools
import time
from typing import Callable

from hbhc import Agent, Verifier


class ToolDenied(PermissionError):
    pass


def hbhc_guard(agent: Agent, verifier: Verifier, stats: dict | None = None,   # 1
               action: str | None = None):
    """Decorator: authenticate `agent` with HBHC before running the tool. The
    proof names the tool (`action`, default: its function name), so with Fix 6
    (bind_action) a tool outside the agent's signed scope is refused."""       # 2
    def deco(tool: Callable):                                                    # 3
        name = action or tool.__name__
        @functools.wraps(tool)                                                   # 4
        def wrapped(*args, **kwargs):                                            # 5
            t = time.perf_counter()                                              # 6
            r = agent.authenticate(verifier, action=name)                        # 7  challenge -> proof -> verify
            if stats is not None:                                                # 8
                stats.setdefault("auth_ms", []).append((time.perf_counter() - t) * 1e3)
            if not r.ok:                                                         # 10
                raise ToolDenied(f"HBHC denied {agent.id}: {r.reason.value}")    # 11
            return tool(*args, **kwargs)                                         # 12
        return wrapped                                                           # 13
    return deco                                                                  # 14


# --- OpenAI-SDK style: guard the dispatch table ---------------------------------
def guard_tool_table(tools: dict[str, Callable], agent: Agent, verifier: Verifier) -> dict:
    return {name: hbhc_guard(agent, verifier, action=name)(fn) for name, fn in tools.items()}


# --- LangChain style: subclass-free wrapper around a tool's _run ------------------
def guard_langchain_tool(tool_obj, agent: Agent, verifier: Verifier):
    tool_obj._run = hbhc_guard(agent, verifier)(tool_obj._run)
    return tool_obj


# --- CrewAI style: tools are callables with a `func` attribute ---------------------
def guard_crewai_tool(tool_obj, agent: Agent, verifier: Verifier):
    tool_obj.func = hbhc_guard(agent, verifier)(tool_obj.func)
    return tool_obj
