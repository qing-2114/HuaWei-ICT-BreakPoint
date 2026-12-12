"""Explicit fault injection only. Never selected by the default runner."""
from copy import deepcopy
from functools import lru_cache
import json

from agentarts.agents.policy import local_agent
from agentarts.workflow.adapter import SIM, EST, VERIFY, RISK, local_transport


def agent_stub(role, payload):
    return local_agent(role, deepcopy(payload))


@lru_cache(maxsize=16)
def _response(name, encoded):
    return local_transport(name, json.loads(encoded))


def tool_stub(name, request):
    """Return an isolated, mutable recording for tests of failure branches."""
    return deepcopy(_response(name, json.dumps(request, sort_keys=True, allow_nan=False)))


class PatchActivationFault:
    """Test-only transport. A missed activation replays the original order on both tools."""
    def __init__(self, transport, rounds):
        self.transport = transport
        self.rounds = frozenset(rounds)
        if not self.rounds <= {1, 2}:
            raise ValueError("故障轮次越界")

    def __call__(self, name, args):
        return self.transport(name, args)


def fault_verification(result, *, residual=False, kept=4):
    """Coherent negative control for the routing tests. No successful evidence added."""
    loss = 1200 if residual else 0
    return dict(result, patch_effective=not residual, retest_passed=not residual and kept >= 4,
                post_patch_loss_cents=loss, remaining_attack_paths=["filler"] if residual else [],
                normal_user_scenarios_preserved=kept, ux_preservation_score=kept / 5,
                calculation_trace=[result["calculation_trace"][0],
                                   f"post_patch_merchant_loss={loss} cents",
                                   f"normal_user_scenarios_preserved={kept}/5"])
