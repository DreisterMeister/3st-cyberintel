"""Cooperative collection deadline; deliberately independent of AI requests."""
import math
import time
from contextlib import contextmanager
from contextvars import ContextVar

COLLECTION_SECONDS = 240
_active = ContextVar("collector_budget", default=None)


class BudgetExhausted(RuntimeError):
    """Expected collection failure: validated caches may still be used."""


class RuntimeBudget:
    def __init__(self, seconds=COLLECTION_SECONDS, clock=None):
        if type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds <= 0:
            raise ValueError("Invalid collection budget")
        self.clock = time.monotonic if clock is None else clock
        self.deadline = self.clock() + seconds

    def remaining(self):
        return max(0.0, self.deadline - self.clock())

    def check(self, required=0):
        if self.remaining() <= required:
            raise BudgetExhausted("Collector runtime budget exhausted")


def check_budget(required=0):
    budget = _active.get()
    if budget is not None:
        budget.check(required)


@contextmanager
def limited_budget(seconds, reserve=0):
    """Child deadline cannot extend its parent; reserve time for later collectors."""
    parent = _active.get()
    allowance = seconds if parent is None else min(seconds, parent.remaining() - reserve)
    if allowance <= 0:
        raise BudgetExhausted("Collector runtime budget exhausted")
    child = RuntimeBudget(allowance, clock=None if parent is None else parent.clock)
    with collection_budget(child):
        yield child


def budget_sleep(delay, sleep=None, reserve=0):
    check_budget(delay + reserve)
    (time.sleep if sleep is None else sleep)(delay)
    check_budget(reserve)


@contextmanager
def collection_budget(budget=None):
    token = _active.set(RuntimeBudget() if budget is None else budget)
    try:
        yield _active.get()
    finally:
        _active.reset(token)
