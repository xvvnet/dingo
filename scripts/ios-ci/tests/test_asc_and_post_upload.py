"""Unit tests for ES256 JWT signing/verification and ASC post-upload processing/review safety."""

import base64
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import asc_client


def load_post_upload():
    spec = importlib.util.spec_from_file_location("asc_post_upload", SCRIPTS_DIR / "asc-post-upload.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _raw_sig_to_der(raw_sig):
    def encode_int(b):
        b = b.lstrip(b"\x00") or b"\x00"
        if b[0] & 0x80:
            b = b"\x00" + b
        return bytes([0x02, len(b)]) + b

    r = encode_int(raw_sig[:32])
    s = encode_int(raw_sig[32:])
    body = r + s
    return bytes([0x30, len(body)]) + body


class FakePostUploadAsc:
    def __init__(self, build_sequence, *, detail_sequence=None, groups=None, group_build_ids=None):
        self.build_sequence = list(build_sequence)
        self.detail_sequence = list(
            detail_sequence
            or [
                {
                    "id": "detail-1",
                    "attributes": {
                        "autoNotifyEnabled": True,
                        "internalBuildState": "IN_BETA_TESTING",
                        "externalBuildState": "READY_FOR_BETA_SUBMISSION",
                    },
                }
            ]
        )
        self.groups = groups or {}
        self.group_build_ids = set(group_build_ids or [])
        self.calls = []

    def list_builds(self, app_id, *, pre_release_version=None, build_version=None):
        self.calls.append(("list_builds", pre_release_version, build_version))
        if len(self.build_sequence) > 1:
            return self.build_sequence.pop(0)
        return self.build_sequence[0]

    def get_build_beta_detail(self, build_id):
        self.calls.append(("get_build_beta_detail", build_id))
        if len(self.detail_sequence) > 1:
            return self.detail_sequence.pop(0)
        return self.detail_sequence[0]

    def patch_build_beta_detail(self, detail_id, *, auto_notify_enabled):
        self.calls.append(("patch_build_beta_detail", detail_id, auto_notify_enabled))
        cur = dict(self.detail_sequence[0])
        attrs = dict(cur["attributes"])
        attrs["autoNotifyEnabled"] = auto_notify_enabled
        cur["attributes"] = attrs
        self.detail_sequence[0] = cur
        return cur

    def patch_build_encryption(self, build_id, *, uses_non_exempt_encryption):
        self.calls.append(("patch_build_encryption", build_id, uses_non_exempt_encryption))
        return {}

    def upsert_what_to_test(self, build_id, locale, whats_new):
        self.calls.append(("upsert_what_to_test", build_id, locale, whats_new))
        return {}

    def find_beta_group(self, app_id, name):
        self.calls.append(("find_beta_group", name))
        return self.groups[name]

    def list_beta_group_build_ids(self, group_id):
        self.calls.append(("list_beta_group_build_ids", group_id))
        return set(self.group_build_ids)

    def add_build_to_beta_group(self, group_id, build_id):
        self.calls.append(("add_build_to_beta_group", group_id, build_id))
        self.group_build_ids.add(build_id)

    def submit_beta_app_review(self, build_id):
        self.calls.append(("submit_beta_app_review", build_id))
        return {"id": "sub-1"}


class AscJwtAndPostUploadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.post = load_post_upload()

    def test_es256_jwt_signs_and_verifies_with_ephemeral_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            priv_path = Path(tmp) / "ephemeral.pem"
            pub_path = Path(tmp) / "ephemeral.pub"
            subprocess.check_call(
                ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv_path)],
                stderr=subprocess.DEVNULL,
            )
            subprocess.check_call(
                ["openssl", "pkey", "-in", str(priv_path), "-pubout", "-out", str(pub_path)],
                stderr=subprocess.DEVNULL,
            )
            pem_text = priv_path.read_text(encoding="utf-8")
            # Accepts both raw PEM and base64-encoded PEM.
            raw_bytes = asc_client.decode_p8_pem(pem_text)
            b64_bytes = asc_client.decode_p8_pem(base64.b64encode(pem_text.encode("utf-8")).decode("ascii"))
            self.assertEqual(raw_bytes, b64_bytes)

            token = asc_client.es256_jwt("TESTKEY123", "00000000-0000-0000-0000-000000000000", raw_bytes, now=1700000000)
            parts = token.split(".")
            self.assertEqual(len(parts), 3)

            def b64d(s):
                return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

            header = json.loads(b64d(parts[0]).decode("utf-8"))
            payload = json.loads(b64d(parts[1]).decode("utf-8"))
            raw_sig = b64d(parts[2])
            self.assertEqual(header, {"alg": "ES256", "kid": "TESTKEY123", "typ": "JWT"})
            self.assertEqual(payload["aud"], "appstoreconnect-v1")
            self.assertEqual(payload["iat"], 1700000000)
            self.assertEqual(payload["exp"], 1700000600)
            self.assertEqual(len(raw_sig), 64)

            sig_der_path = Path(tmp) / "sig.der"
            sig_der_path.write_bytes(_raw_sig_to_der(raw_sig))
            verify = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", str(pub_path), "-signature", str(sig_der_path)],
                input=f"{parts[0]}.{parts[1]}".encode("ascii"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(verify.returncode, 0, verify.stderr.decode("utf-8", errors="replace"))

    def test_upload_only_waits_for_valid_and_leaves_external_settings_alone(self):
        asc = FakePostUploadAsc(
            build_sequence=[
                [],  # initial propagation delay
                [{"id": "b1", "attributes": {"version": "7", "processingState": "PROCESSING"}}],
                [{"id": "b1", "attributes": {"version": "7", "processingState": "VALID", "usesNonExemptEncryption": False}}],
            ]
        )
        t = [0.0]

        def fake_clock():
            return t[0]

        def fake_sleep(sec):
            t[0] += sec

        res = self.post.process_and_distribute(
            asc,
            app_id="app-1",
            apple_version="0.1.0",
            product_version="1.6.1",
            build_number="7",
            distribution="upload-only",
            what_to_test="Test notes",
            poll_interval=10,
            timeout_seconds=100,
            clock_fn=fake_clock,
            sleep_fn=fake_sleep,
            log_fn=lambda _: None,
        )
        self.assertEqual(res["processing_state"], "VALID")
        self.assertEqual(res["auto_notify_enabled"], "true")
        self.assertEqual(res["review_submitted"], "false")
        self.assertEqual(res["external_group_attached"], "")
        self.assertNotIn("patch_build_beta_detail", [c[0] for c in asc.calls])
        self.assertIn(("upsert_what_to_test", "b1", "en-US", "Dingo 1.6.1 (Build 7)\n\nTest notes"), asc.calls)
        call_names = [c[0] for c in asc.calls]
        self.assertNotIn("add_build_to_beta_group", call_names)
        self.assertNotIn("submit_beta_app_review", call_names)

    def test_internal_group_compliance_retry_and_idempotency(self):
        group = {"id": "ig", "attributes": {"isInternalGroup": True}}
        asc = FakePostUploadAsc(
            build_sequence=[[{"id": "b", "attributes": {"processingState": "VALID", "version": "2"}}]],
            groups={"Dingo Internal": group},
        )

        def distribute():
            self.post.process_and_distribute(
                asc, app_id="a", apple_version="0.1.0", product_version="1.6.1",
                build_number="2", distribution="internal-only", log_fn=lambda _: None,
            )

        detail = asc.detail_sequence[0]["attributes"]
        detail["internalBuildState"] = "MISSING_EXPORT_COMPLIANCE"
        with self.assertRaisesRegex(RuntimeError, "export compliance"):
            distribute()
        self.assertFalse(asc.group_build_ids)
        asc.group_build_ids.add("b")
        with self.assertRaisesRegex(RuntimeError, "export compliance"):
            distribute()
        asc.group_build_ids.clear()
        detail["internalBuildState"] = "READY_FOR_BETA_TESTING"
        group["attributes"]["isInternalGroup"] = False
        with self.assertRaises(ValueError):
            distribute()
        group["attributes"]["isInternalGroup"] = True
        distribute()
        distribute()
        self.assertEqual(asc.calls.count(("add_build_to_beta_group", "ig", "b")), 1)
        self.assertNotIn("patch_build_beta_detail", [c[0] for c in asc.calls])
        self.assertNotIn("submit_beta_app_review", [c[0] for c in asc.calls])

    def test_failed_and_invalid_builds_fail_immediately(self):
        for bad_state in ("FAILED", "INVALID"):
            with self.subTest(state=bad_state):
                asc = FakePostUploadAsc(
                    build_sequence=[[{"id": "b1", "attributes": {"version": "8", "processingState": bad_state}}]]
                )
                with self.assertRaises(RuntimeError):
                    self.post.process_and_distribute(
                        asc,
                        app_id="app-1",
                        apple_version="0.1.0",
                        product_version="1.6.1",
                        build_number="8",
                        log_fn=lambda _: None,
                    )

    def test_external_group_without_explicit_review_does_not_submit_review(self):
        asc = FakePostUploadAsc(
            build_sequence=[[{"id": "b2", "attributes": {"version": "9", "processingState": "VALID"}}]],
            groups={"Public Beta": {"id": "g-ext", "attributes": {"name": "Public Beta", "isInternalGroup": False}}},
        )
        res = self.post.process_and_distribute(
            asc,
            app_id="app-1",
            apple_version="0.1.0",
            product_version="1.6.1",
            build_number="9",
            distribution="external-group",
            external_group="Public Beta",
            submit_external_review=False,
            auto_notify_external=False,
            log_fn=lambda _: None,
        )
        self.assertEqual(res["external_group_attached"], "Public Beta")
        self.assertEqual(res["review_submitted"], "false")
        self.assertEqual(res["auto_notify_enabled"], "false")
        self.assertIn(("add_build_to_beta_group", "g-ext", "b2"), asc.calls)
        self.assertIn(("upsert_what_to_test", "b2", "en-US", "Dingo 1.6.1 (Build 9)"), asc.calls)
        self.assertNotIn("submit_beta_app_review", [c[0] for c in asc.calls])

    def test_external_group_with_explicit_review_submits_once_and_skips_when_already_approved(self):
        asc = FakePostUploadAsc(
            build_sequence=[[{"id": "b3", "attributes": {"version": "10", "processingState": "VALID"}}]],
            detail_sequence=[
                {
                    "id": "detail-1",
                    "attributes": {
                        "autoNotifyEnabled": False,
                        "internalBuildState": "IN_BETA_TESTING",
                        "externalBuildState": "READY_FOR_BETA_SUBMISSION",
                    },
                },
                {
                    "id": "detail-1",
                    "attributes": {
                        "autoNotifyEnabled": False,
                        "internalBuildState": "IN_BETA_TESTING",
                        "externalBuildState": "READY_FOR_BETA_SUBMISSION",
                    },
                },
                {
                    "id": "detail-1",
                    "attributes": {
                        "autoNotifyEnabled": False,
                        "internalBuildState": "IN_BETA_TESTING",
                        "externalBuildState": "WAITING_FOR_BETA_REVIEW",
                    },
                },
            ],
            groups={"Public Beta": {"id": "g-ext", "attributes": {"name": "Public Beta", "isInternalGroup": False}}},
        )
        res = self.post.process_and_distribute(
            asc,
            app_id="app-1",
            apple_version="0.1.0",
            product_version="1.6.1",
            build_number="10",
            distribution="external-group",
            external_group="Public Beta",
            submit_external_review=True,
            auto_notify_external=False,
            log_fn=lambda _: None,
        )
        self.assertEqual(res["review_submitted"], "true")
        self.assertEqual(res["external_state"], "WAITING_FOR_BETA_REVIEW")
        self.assertIn(("submit_beta_app_review", "b3"), asc.calls)

        # Already approved train build: idempotent, no duplicate review submission.
        asc2 = FakePostUploadAsc(
            build_sequence=[[{"id": "b4", "attributes": {"version": "11", "processingState": "VALID"}}]],
            detail_sequence=[
                {
                    "id": "detail-2",
                    "attributes": {
                        "autoNotifyEnabled": False,
                        "internalBuildState": "IN_BETA_TESTING",
                        "externalBuildState": "IN_BETA_TESTING",
                    },
                }
            ],
            groups={"Public Beta": {"id": "g-ext", "attributes": {"name": "Public Beta", "isInternalGroup": False}}},
            group_build_ids={"b4"},
        )
        res2 = self.post.process_and_distribute(
            asc2,
            app_id="app-1",
            apple_version="0.1.0",
            product_version="1.6.1",
            build_number="11",
            distribution="external-group",
            external_group="Public Beta",
            submit_external_review=True,
            auto_notify_external=False,
            log_fn=lambda _: None,
        )
        self.assertEqual(res2["review_submitted"], "false")
        self.assertNotIn("add_build_to_beta_group", [c[0] for c in asc2.calls])
        self.assertNotIn("submit_beta_app_review", [c[0] for c in asc2.calls])


if __name__ == "__main__":
    unittest.main()
