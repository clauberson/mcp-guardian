import unittest

from lab.evidence_contract import summarize

COMMIT = "a" * 40
HASH = "b" * 64


def fixture(status="not_run"):
    executed = status != "not_run"
    return {"schema_version": 1, "candidate": COMMIT,
            "environment": {"hypervisor": "synthetic", "client_guest": "linux",
                            "candidate_guest": "linux", "snapshot": "fixture",
                            "isolation_sha256": HASH},
            "scenarios": [
                {"id": f"L{i:02d}", "status": status,
                 "started_utc": "2026-01-01T00:00:00Z" if executed else None,
                 "ended_utc": "2026-01-01T00:00:01Z" if executed else None,
                 "baseline_sha256": HASH if executed else None,
                 "candidate_sha256": HASH if executed else None,
                 "witness_sha256": HASH if executed else None}
                for i in range(1, 13)]}


class EvidenceContractTests(unittest.TestCase):
    def test_unexecuted_matrix_is_not_a_pass(self):
        result = summarize(fixture(), COMMIT)
        self.assertEqual(result["counts"], {"pass": 0, "fail": 0, "not_run": 12})
        self.assertFalse(result["all_scenarios_reported_pass"])

    def test_reported_pass_never_claims_verification(self):
        result = summarize(fixture("pass"), COMMIT)
        self.assertTrue(result["all_scenarios_reported_pass"])
        for field in ("artifact_contents_verified", "vm_execution_verified",
                      "human_acceptance_verified", "runtime_protection_validated"):
            self.assertFalse(result[field])

    def test_wrong_sha_and_incomplete_matrix(self):
        with self.assertRaises(ValueError):
            summarize(fixture(), "c" * 40)
        data = fixture()
        data["scenarios"].pop()
        with self.assertRaises(ValueError):
            summarize(data, COMMIT)

    def test_rejects_duplicate_unknown_and_untyped_scenarios(self):
        for key, value in (("id", "L02"), ("id", "L99"), ("status", [])):
            data = fixture()
            data["scenarios"][0][key] = value
            with self.assertRaises(ValueError):
                summarize(data, COMMIT)

    def test_rejects_missing_hash_reversed_time_and_fabricated_not_run_evidence(self):
        for key, value in (("witness_sha256", None), ("ended_utc", "2025-01-01T00:00:00Z"),
                           ("candidate_sha256", "bad")):
            data = fixture("pass")
            data["scenarios"][0][key] = value
            with self.assertRaises(ValueError):
                summarize(data, COMMIT)
        data = fixture()
        data["scenarios"][0]["witness_sha256"] = HASH
        with self.assertRaises(ValueError):
            summarize(data, COMMIT)

    def test_rejects_extra_payload_and_boolean_version(self):
        for key, value in (("raw_payload", "synthetic"), ("schema_version", True)):
            data = fixture()
            data[key] = value
            with self.assertRaises(ValueError):
                summarize(data, COMMIT)

    def test_failed_scenario_is_counted(self):
        data = fixture("pass")
        data["scenarios"][0]["status"] = "fail"
        result = summarize(data, COMMIT)
        self.assertEqual(result["counts"]["fail"], 1)
        self.assertFalse(result["all_scenarios_reported_pass"])
