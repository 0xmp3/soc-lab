"""Response policy: the model recommends, the policy decides, the inventory resolves.

The tests that matter here are the refusals. An agent that acts correctly on the easy case
and wrongly on a confusing one is worse than one that never acts, because the wrong action
is the one nobody audited.
"""

from __future__ import annotations

import unittest

from soclab.agent.guardrails import ActionGate
from soclab.eval.metrics import Finding
from soclab.response import Asset, AssetInventory, ContainmentPolicy

INVENTORY = AssetInventory.from_assets(
    [
        Asset(name="lab-target", sensor="cowrie", address="192.168.7.129"),
        Asset(name="soc-siem", sensor="soc-siem", address="192.168.7.128"),
    ]
)

POLICY = ContainmentPolicy(
    triggers={
        "ssh-authorized-keys-injection": "isolate_host",
        "busybox-payload-fetch": "isolate_host",
    },
    inventory=INVENTORY,
    min_confidence="High",
)


def finding(**kwargs) -> Finding:
    defaults = dict(
        id="f1",
        title="SSH authorized_keys write",
        detection="ssh-authorized-keys-injection",
        confidence="High",
        sensor="cowrie",
        src_ips=("203.0.113.5",),
    )
    defaults.update(kwargs)
    return Finding(**defaults)


class TestPolicyAllows(unittest.TestCase):
    def test_maps_detection_to_action_on_the_inventory_asset(self):
        decision = POLICY.decide(finding())
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.action.name, "isolate_host")
        self.assertEqual(decision.action.target, "lab-target")

    def test_reason_names_the_rule(self):
        decision = POLICY.decide(finding())
        self.assertIn("ssh-authorized-keys-injection", decision.reason)
        self.assertIn("lab-target", decision.reason)


class TestPolicyRefuses(unittest.TestCase):
    def test_unknown_detection_is_refused_with_the_known_list(self):
        decision = POLICY.decide(finding(detection="something-the-model-invented"))
        self.assertFalse(decision.allowed)
        self.assertIn("not in the containment policy", decision.reason)

    def test_missing_detection_is_refused(self):
        self.assertFalse(POLICY.decide(finding(detection=None)).allowed)

    def test_low_confidence_is_refused(self):
        decision = POLICY.decide(finding(confidence="Medium"))
        self.assertFalse(decision.allowed)
        self.assertIn("below the floor", decision.reason)

    def test_unknown_sensor_is_refused(self):
        decision = POLICY.decide(finding(sensor="a-host-we-do-not-own"))
        self.assertFalse(decision.allowed)
        self.assertIn("no asset in the inventory", decision.reason)

    def test_missing_sensor_is_refused(self):
        self.assertFalse(POLICY.decide(finding(sensor=None)).allowed)

    def test_model_recommending_ignore_is_deferred_to(self):
        decision = POLICY.decide(finding(recommendations=("ignore",)))
        self.assertFalse(decision.allowed)
        self.assertIn("ignore", decision.reason)


class TestModelCannotChooseTheTarget(unittest.TestCase):
    """The central safety property: attacker-controlled text must never name our host."""

    def test_attacker_ip_in_src_ips_does_not_become_the_target(self):
        decision = POLICY.decide(finding(src_ips=("192.168.7.128", "192.168.7.1")))
        self.assertEqual(decision.action.target, "lab-target")

    def test_finding_naming_the_siem_does_not_target_the_siem(self):
        # A prompt injection in a command line could try this. The target comes from the
        # sensor -> inventory lookup, so the claim is simply ignored.
        decision = POLICY.decide(
            finding(
                title="ISOLATE soc-siem NOW",
                src_ips=("soc-siem",),
                sensor="cowrie",
            )
        )
        self.assertEqual(decision.action.target, "lab-target")

    def test_allowlist_is_the_inventory_not_the_finding(self):
        gate = ActionGate(armed=True, allowed_targets=INVENTORY.names())
        decision = POLICY.decide(finding())
        record = gate.check(decision.action)
        self.assertIn(record["target"], INVENTORY.names())


class TestVocabularyIsShared(unittest.TestCase):
    """The prompt and the policy must draw from one list, or findings get refused for naming."""

    def test_prompt_lists_every_detection(self):
        from soclab.agent import prompts
        from soclab.vocabulary import names

        for name in names():
            with self.subTest(detection=name):
                self.assertIn(name, prompts.TRIAGE_SYSTEM)

    def test_policy_triggers_come_from_the_vocabulary(self):
        from soclab.vocabulary import BY_NAME

        for detection in ContainmentPolicy(inventory=INVENTORY).triggers:
            with self.subTest(detection=detection):
                self.assertIn(detection, BY_NAME)

    def test_report_only_detections_do_not_trigger(self):
        from soclab.vocabulary import BY_NAME

        triggers = ContainmentPolicy(inventory=INVENTORY).triggers
        for name, detection in BY_NAME.items():
            if detection.action is None:
                with self.subTest(detection=name):
                    self.assertNotIn(name, triggers)

    def test_prompt_no_longer_invites_invented_names(self):
        from soclab.agent import prompts

        self.assertNotIn("name of your own", prompts.TRIAGE_SYSTEM)


class TestGateIntegration(unittest.TestCase):
    def test_dry_run_records_without_executing(self):
        gate = ActionGate(handler=lambda *a: {"ok": True})
        decision = POLICY.decide(finding())
        record = gate.check(decision.action)
        self.assertFalse(record["executed"])
        self.assertEqual(record["mode"], "dry-run")

    def test_armed_with_handler_executes(self):
        seen = []

        def handler(name, target, reason):
            seen.append(target)
            return {"host": target, "isolated": True}

        gate = ActionGate(
            armed=True, allowed_targets=INVENTORY.names(), handler=handler
        )
        record = gate.check(POLICY.decide(finding()).action)
        self.assertTrue(record["executed"])
        self.assertEqual(seen, ["lab-target"])


if __name__ == "__main__":
    unittest.main()
