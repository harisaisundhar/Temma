"""Guard and gateway share one constraint check."""

from hypothesis import given, settings
from hypothesis import strategies as st

from temma.policy.checks import check_value
from temma.policy.ir import ArgConstraint
from temma.proof.gateway import constraint_ok


@settings(max_examples=40, deadline=None)
@given(
    value=st.text(max_size=24),
    choice=st.lists(st.text(min_size=1, max_size=6), max_size=4),
    low=st.integers(min_value=0, max_value=10),
    high=st.integers(min_value=0, max_value=20),
)
def test_guard_and_gateway_agree(value: str, choice: list[str], low: int, high: int):
    arg = ArgConstraint(one_of=choice or None, min=low, max=max(low, high))
    assert check_value(value, arg, set(choice), endorse=True) == constraint_ok(value, arg, set(choice), endorse=True)
