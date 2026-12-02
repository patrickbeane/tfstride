from __future__ import annotations

import unittest

from tfstride.analysis.rule_definitions import RuleContribution, RuleDefinition, RuleEvaluationContext
from tfstride.analysis.rule_registry import RulePolicy, default_rule_metadata, default_rule_registry
from tfstride.analysis.stride_rules import StrideRuleEngine
from tfstride.analysis.undecided import (
    UNDECIDED_OBSERVATION_CATEGORY,
    UndecidedRuleEvaluation,
    UndecidedRuleRecorder,
    build_undecided_rule_observations,
    unknown_input_evidence,
)
from tfstride.models import Finding, ResourceInventory

RULE_ID = "aws-iam-wildcard-permissions"


class UndecidedRuleRecorderTests(unittest.TestCase):
    def test_record_dedupes_inputs_and_resources_in_order(self) -> None:
        recorder = UndecidedRuleRecorder()

        recorder.record(
            rule_id=RULE_ID,
            affected_resources=["aws_iam_role.app", "aws_iam_role.app"],
            unknown_inputs=["aws_iam_role.app.inline_policy[0].policy", "", "aws_iam_role.app.inline_policy[0].policy"],
        )

        self.assertEqual(
            recorder.records(),
            (
                UndecidedRuleEvaluation(
                    rule_id=RULE_ID,
                    affected_resources=("aws_iam_role.app",),
                    unknown_inputs=("aws_iam_role.app.inline_policy[0].policy",),
                ),
            ),
        )

    def test_record_requires_an_unknown_input_and_a_resource(self) -> None:
        recorder = UndecidedRuleRecorder()

        with self.assertRaisesRegex(ValueError, "unknown input"):
            recorder.record(rule_id=RULE_ID, affected_resources=["aws_iam_role.app"], unknown_inputs=[])
        with self.assertRaisesRegex(ValueError, "affected resource"):
            recorder.record(rule_id=RULE_ID, affected_resources=[], unknown_inputs=["x.policy"])
        self.assertEqual(recorder.records(), ())

    def test_unknown_input_evidence_is_sorted_and_deduplicated(self) -> None:
        evidence = unknown_input_evidence(["b.policy", "a.policy", "b.policy"])

        assert evidence is not None
        self.assertEqual(evidence.key, "unknown_inputs")
        self.assertEqual(evidence.values, ["a.policy", "b.policy"])
        self.assertIsNone(unknown_input_evidence([]))


class UndecidedRuleObservationTests(unittest.TestCase):
    def test_observation_names_the_rule_and_its_unknown_inputs(self) -> None:
        records = [
            UndecidedRuleEvaluation(RULE_ID, ("aws_iam_role.app",), ("aws_iam_role.app.inline_policy[0].policy",)),
            UndecidedRuleEvaluation(RULE_ID, ("aws_iam_role.app",), ("aws_iam_policy.extra.policy",)),
        ]

        observations = build_undecided_rule_observations(records, default_rule_registry())

        self.assertEqual(len(observations), 1)
        observation = observations[0]
        title = default_rule_metadata(RULE_ID).title
        self.assertEqual(observation.observation_id, f"{RULE_ID}-input-unknown")
        self.assertEqual(observation.category, UNDECIDED_OBSERVATION_CATEGORY)
        self.assertEqual(
            observation.title,
            f"Rule `{RULE_ID}` was not evaluated: security input unknown at plan time",
        )
        self.assertEqual(observation.affected_resources, ["aws_iam_role.app"])
        self.assertIn(f'"{title}"', observation.rationale)
        self.assertIn("No finding was reported for this rule here", observation.rationale)
        self.assertEqual(
            {item.key: item.values for item in observation.evidence},
            {
                "rule_id": [RULE_ID],
                "rule_title": [title],
                "unknown_inputs": ["aws_iam_policy.extra.policy", "aws_iam_role.app.inline_policy[0].policy"],
            },
        )

    def test_distinct_resources_and_rules_get_separate_sorted_observations(self) -> None:
        records = [
            UndecidedRuleEvaluation("aws-role-trust-expansion", ("aws_iam_role.b",), ("aws_iam_role.b.x",)),
            UndecidedRuleEvaluation(RULE_ID, ("aws_iam_role.b",), ("aws_iam_role.b.y",)),
            UndecidedRuleEvaluation(RULE_ID, ("aws_iam_role.a",), ("aws_iam_role.a.y",)),
        ]

        observations = build_undecided_rule_observations(records, default_rule_registry())

        self.assertEqual(
            [(item.observation_id, item.affected_resources) for item in observations],
            [
                ("aws-iam-wildcard-permissions-input-unknown", ["aws_iam_role.a"]),
                ("aws-iam-wildcard-permissions-input-unknown", ["aws_iam_role.b"]),
                ("aws-role-trust-expansion-input-unknown", ["aws_iam_role.b"]),
            ],
        )


class UndecidedRuleEngineTests(unittest.TestCase):
    def _engine(self) -> StrideRuleEngine:
        def detector(context: RuleEvaluationContext, rule_id: str) -> list[Finding]:
            context.undecided.record(
                rule_id=rule_id,
                affected_resources=["aws_iam_policy.pending"],
                unknown_inputs=["aws_iam_policy.pending.policy"],
            )
            return []

        definition = RuleDefinition(default_rule_metadata(RULE_ID), detector)
        return StrideRuleEngine(rule_contribution=RuleContribution(((definition,),)))

    def test_engine_returns_undecided_evaluations_from_rules(self) -> None:
        result = self._engine().evaluate_with_undecided(ResourceInventory(provider="aws", resources=[]), [])

        self.assertEqual(result.findings, [])
        self.assertEqual(
            result.undecided,
            (UndecidedRuleEvaluation(RULE_ID, ("aws_iam_policy.pending",), ("aws_iam_policy.pending.policy",)),),
        )

    def test_disabled_rules_record_nothing(self) -> None:
        result = self._engine().evaluate_with_undecided(
            ResourceInventory(provider="aws", resources=[]),
            [],
            rule_policy=RulePolicy(enabled_rule_ids=frozenset()),
        )

        self.assertEqual(result.undecided, ())

    def test_each_evaluation_starts_with_an_empty_recorder(self) -> None:
        engine = self._engine()
        inventory = ResourceInventory(provider="aws", resources=[])

        engine.evaluate_with_undecided(inventory, [])
        second = engine.evaluate_with_undecided(inventory, [])

        self.assertEqual(len(second.undecided), 1)


if __name__ == "__main__":
    unittest.main()
