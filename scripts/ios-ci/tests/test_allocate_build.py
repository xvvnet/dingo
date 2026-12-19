"""Unit tests for monotonic iOS build reservation across ASC max, durable GitHub ledger, and races."""

import copy
import importlib.util
from pathlib import Path
import sys
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def load_allocate():
    spec = importlib.util.spec_from_file_location("allocate_build", SCRIPTS_DIR / "allocate-build.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeAsc:
    def __init__(self, builds=None, groups=None, app_id="100000001"):
        self.app_id = app_id
        self.builds = builds or []
        self.groups = groups or {}

    def find_app_by_bundle_id(self, bundle_id):
        if bundle_id != "net.xvv.dingo.ios":
            raise RuntimeError("unknown bundle id")
        return {"id": self.app_id, "attributes": {"bundleId": bundle_id}}

    def find_beta_group(self, app_id, name):
        if name not in self.groups:
            raise RuntimeError(f"Beta group '{name}' not found")
        return self.groups[name]

    def max_build_number(self, app_id):
        from asc_client import parse_build_int

        highest = 0
        for ver in self.builds:
            parsed = parse_build_int(ver)
            if parsed is not None and parsed > highest:
                highest = parsed
        return highest, len(self.builds)


class FakeLedger:
    def __init__(self, initial=None, conflicts_before_success=0, concurrent_jump_to=None):
        self.sha = "sha-0" if initial is not None else None
        self.ledger = copy.deepcopy(initial)
        self.conflicts_remaining = conflicts_before_success
        self.concurrent_jump_to = concurrent_jump_to
        self.write_calls = 0

    def read_ledger(self, bundle_id="net.xvv.dingo.ios"):
        if self.ledger is None:
            return None, {
                "schema": 1,
                "bundleId": bundle_id,
                "highestReservedBuild": 0,
                "trains": {},
            }
        return self.sha, copy.deepcopy(self.ledger)

    def write_ledger(self, parent_sha, ledger, message):
        self.write_calls += 1
        if self.conflicts_remaining > 0:
            self.conflicts_remaining -= 1
            # Simulate a concurrent runner advancing the ledger before our CAS write.
            bumped = self.concurrent_jump_to or ((self.ledger or {}).get("highestReservedBuild", 0) + 1)
            self.sha = f"sha-conflict-{self.write_calls}"
            self.ledger = {
                "schema": 1,
                "bundleId": "net.xvv.dingo.ios",
                "highestReservedBuild": bumped,
                "trains": {"0.1.0": {"lastReservedBuild": bumped, "reservations": []}},
            }
            raise self.conflict_cls("Update is not a fast forward")
        self.sha = f"sha-commit-{self.write_calls}"
        self.ledger = copy.deepcopy(ledger)
        return self.sha


class AllocateBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_allocate()
        FakeLedger.conflict_cls = cls.mod.LedgerConflictError

    def test_fresh_app_and_ledger_starts_at_1(self):
        asc = FakeAsc(builds=[])
        ledger = FakeLedger(initial=None)
        res = self.mod.reserve_build(
            asc, ledger, product_version="1.6.1", sha="abc", run_id="1", run_attempt=1,
            now_fn=lambda: "2026-12-19T00:00:00Z",
        )
        self.assertEqual(res["build_number"], "1")
        self.assertEqual(res["asc_max"], "0")
        self.assertEqual(res["ledger_prev"], "0")
        self.assertEqual(ledger.ledger["highestReservedBuild"], 1)

    def test_numeric_asc_max_beats_string_ordering(self):
        # String max would wrongly pick "9" over "10"; numeric max must pick 10 -> reserve 11.
        asc = FakeAsc(builds=["1", "2", "9", "10", "3.4.5"])
        ledger = FakeLedger(initial=None)
        res = self.mod.reserve_build(asc, ledger, product_version="1.6.1", run_id="2", run_attempt=1)
        self.assertEqual(res["build_number"], "11")
        self.assertEqual(res["asc_max"], "10")

    def test_failed_upload_and_rerun_never_reuses_reserved_build(self):
        # ASC still only has build 10 because build 11 failed upload; ledger remembers 11.
        asc = FakeAsc(builds=["10"])
        ledger = FakeLedger(
            initial={
                "schema": 1,
                "bundleId": "net.xvv.dingo.ios",
                "highestReservedBuild": 11,
                "trains": {"0.1.0": {"lastReservedBuild": 11, "reservations": [{"build": 11}]}},
            }
        )
        res1 = self.mod.reserve_build(asc, ledger, product_version="1.6.1", run_id="10", run_attempt=2)
        self.assertEqual(res1["build_number"], "12")
        # Another failed upload / rerun reserves 13.
        res2 = self.mod.reserve_build(asc, ledger, product_version="1.6.1", run_id="10", run_attempt=3)
        self.assertEqual(res2["build_number"], "13")

    def test_external_manual_upload_advances_past_ledger(self):
        # Someone uploaded build 25 from Xcode; ledger only knows 13 -> next must be 26.
        asc = FakeAsc(builds=["13", "25"])
        ledger = FakeLedger(
            initial={
                "schema": 1,
                "bundleId": "net.xvv.dingo.ios",
                "highestReservedBuild": 13,
                "trains": {"0.1.0": {"lastReservedBuild": 13, "reservations": []}},
            }
        )
        res = self.mod.reserve_build(asc, ledger, product_version="1.6.1", run_id="11", run_attempt=1)
        self.assertEqual(res["build_number"], "26")

    def test_min_build_floor_respected(self):
        asc = FakeAsc(builds=["5"])
        ledger = FakeLedger(initial=None)
        res = self.mod.reserve_build(
            asc, ledger, product_version="1.6.1", min_build_floor=100, run_id="12", run_attempt=1
        )
        self.assertEqual(res["build_number"], "101")

    def test_cas_conflict_retries_and_allocates_strictly_higher(self):
        asc = FakeAsc(builds=["20"])
        ledger = FakeLedger(initial=None, conflicts_before_success=1, concurrent_jump_to=21)
        res = self.mod.reserve_build(
            asc, ledger, product_version="1.6.1", run_id="13", run_attempt=1, sleep_fn=lambda _: None
        )
        self.assertEqual(ledger.write_calls, 2)
        self.assertEqual(res["build_number"], "22")
        self.assertEqual(res["ledger_prev"], "21")

    def test_invalid_external_group_fails_before_burning_build(self):
        asc = FakeAsc(
            builds=["5"],
            groups={
                "Team Internal": {"id": "g1", "attributes": {"name": "Team Internal", "isInternalGroup": True}},
            },
        )
        ledger = FakeLedger(initial=None)
        with self.assertRaises(RuntimeError):
            self.mod.reserve_build(
                asc, ledger, distribution="external-group", external_group="Missing Group"
            )
        self.assertEqual(ledger.write_calls, 0)

        # Internal group must be rejected for distribution=external-group BEFORE writing ledger.
        with self.assertRaises(ValueError):
            self.mod.reserve_build(
                asc, ledger, distribution="external-group", external_group="Team Internal"
            )
        self.assertEqual(ledger.write_calls, 0)

    def test_group_type_must_be_explicit_before_reserving(self):
        for mode, flags in [("internal-only", {}), ("internal-only", {"isInternalGroup": False}),
                            ("external-group", {})]:
            with self.subTest(mode=mode, flags=flags):
                ledger = FakeLedger(initial=None)
                asc = FakeAsc(groups={"Dingo Internal": {"attributes": flags}})
                with self.assertRaises(ValueError):
                    self.mod.reserve_build(asc, ledger, distribution=mode, external_group="Dingo Internal")
                self.assertEqual(ledger.write_calls, 0)

    def test_ledger_conflict_is_not_an_empty_ledger(self):
        from urllib.error import HTTPError

        def conflict(request, **kwargs):
            raise HTTPError(request.full_url, 409, "Conflict", {}, None)

        ledger = self.mod.GitHubLedgerClient("xvvnet/dingo", "test", opener=conflict, max_retries=1)
        with self.assertRaises(self.mod.GitHubApiError):
            ledger.read_ledger()

    def test_ledger_ref_restricted_to_notes_namespace(self):
        with self.assertRaises(ValueError):
            self.mod.GitHubLedgerClient("xvvnet/dingo", "fake-tok", ref="refs/heads/main")
        with self.assertRaises(ValueError):
            self.mod.GitHubLedgerClient("xvvnet/dingo", "fake-tok", ref="refs/tags/v0.1.0")


if __name__ == "__main__":
    unittest.main()
