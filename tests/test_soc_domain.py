"""Deterministic incident state-machine tests, no database required."""
import unittest
from uuid import UUID

from app.soc import Transition, transition

ACTOR = UUID(int=1)
OTHER = UUID(int=2)


class TestSocDomain(unittest.TestCase):
    def test_claim(self):
        self.assertEqual(transition("open", None, ACTOR, "analyst", "claim", None),
                         Transition("in_review", ACTOR, None))

    def test_release(self):
        for role, assignee in (("analyst", ACTOR), ("admin", OTHER)):
            self.assertEqual(transition("in_review", assignee, ACTOR, role, "release", None),
                             Transition("open", None, None))

    def test_resolutions(self):
        for resolution in ("phishing", "benign", "inconclusive"):
            self.assertEqual(transition("in_review", ACTOR, ACTOR, "analyst", "close", resolution),
                             Transition("closed", ACTOR, resolution))

    def test_user_cannot_triage(self):
        with self.assertRaises(PermissionError):
            transition("open", None, ACTOR, "user", "claim", None)

    def test_cannot_skip_review_or_reopen_closed(self):
        for status, assignee, action, res in (("open", None, "close", "benign"),
                                              ("closed", ACTOR, "release", None),
                                              ("in_review", OTHER, "close", "benign"),
                                              ("in_review", OTHER, "claim", None)):
            with self.subTest(status=status, action=action), self.assertRaises(RuntimeError):
                transition(status, assignee, ACTOR, "admin", action, res)

    def test_invalid_action_and_resolution(self):
        for action, res in (("close", None), ("close", "unknown"), ("claim", "benign"), ("reopen", None)):
            with self.subTest(action=action, res=res), self.assertRaises(ValueError):
                transition("in_review", ACTOR, ACTOR, "analyst", action, res)
