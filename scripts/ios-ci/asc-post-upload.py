#!/usr/bin/env python3
"""Wait on Linux for App Store Connect build processing and apply explicit TestFlight actions.

Never submits external Beta App Review or invites external testers unless explicitly requested.
"""

import json
import os
from pathlib import Path
import sys
import time

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from asc_client import AscClient


VALID_DISTRIBUTIONS = ("upload-only", "internal-only", "external-group")
FAIL_EXTERNAL_STATES = {"BETA_REJECTED", "EXPIRED", "MISSING_EXPORT_COMPLIANCE", "PROCESSING_EXCEPTION"}
APPROVED_OR_IN_REVIEW_STATES = {
    "READY_FOR_BETA_TESTING",
    "IN_BETA_TESTING",
    "WAITING_FOR_BETA_REVIEW",
    "IN_BETA_REVIEW",
}


def _parse_bool(value):
    return str(value or "").strip().lower() in ("true", "1", "yes")


def wait_for_build_processing(
    asc_client,
    *,
    app_id,
    apple_version,
    build_number,
    poll_interval=20,
    timeout_seconds=2100,
    clock_fn=time.monotonic,
    sleep_fn=time.sleep,
    log_fn=print,
):
    """Poll ASC until the uploaded build reaches VALID (or fails on FAILED/INVALID/timeout)."""
    deadline = clock_fn() + timeout_seconds
    last_state = None
    while True:
        builds = asc_client.list_builds(
            app_id,
            pre_release_version=apple_version,
            build_version=str(build_number),
        )
        # Filter strictly by exact CFBundleVersion in case ASC filter matches broadly.
        exact = [
            b for b in builds
            if str((b.get("attributes") or {}).get("version", "")).strip() == str(build_number)
        ]
        if exact:
            exact.sort(key=lambda b: (b.get("attributes") or {}).get("uploadedDate") or "", reverse=True)
            build = exact[0]
            state = (build.get("attributes") or {}).get("processingState") or "UNKNOWN"
            if state != last_state:
                log_fn(f"ASC build {apple_version} ({build_number}) state: {state}")
                last_state = state
            if state == "VALID":
                return build
            if state in ("FAILED", "INVALID"):
                raise RuntimeError(
                    f"App Store Connect rejected build {apple_version} ({build_number}) "
                    f"with processingState={state}"
                )
        else:
            if last_state != "AWAITING_INDEX":
                log_fn(
                    f"Waiting for uploaded build {apple_version} ({build_number}) "
                    "to appear in App Store Connect..."
                )
                last_state = "AWAITING_INDEX"

        remaining = deadline - clock_fn()
        if remaining <= 0:
            raise TimeoutError(
                f"Timed out waiting for ASC build {apple_version} ({build_number}) "
                f"(last observed state: {last_state})"
            )
        sleep_fn(min(poll_interval, remaining))


def process_and_distribute(
    asc_client,
    *,
    app_id,
    apple_version,
    product_version,
    build_number,
    distribution="upload-only",
    external_group="",
    submit_external_review=False,
    auto_notify_external=False,
    what_to_test="",
    what_to_test_locale="en-US",
    uses_non_exempt_encryption=None,
    poll_interval=20,
    timeout_seconds=2100,
    clock_fn=time.monotonic,
    sleep_fn=time.sleep,
    log_fn=print,
):
    if distribution not in VALID_DISTRIBUTIONS:
        raise ValueError(f"Unsupported distribution: {distribution}")
    if distribution != "external-group" and (external_group or submit_external_review or auto_notify_external):
        raise ValueError(
            f"External group/review/notify options are disallowed when distribution='{distribution}'"
        )
    if distribution == "external-group" and not external_group.strip():
        raise ValueError("external_group is required when distribution='external-group'")

    build = wait_for_build_processing(
        asc_client,
        app_id=app_id,
        apple_version=apple_version,
        build_number=build_number,
        poll_interval=poll_interval,
        timeout_seconds=timeout_seconds,
        clock_fn=clock_fn,
        sleep_fn=sleep_fn,
        log_fn=log_fn,
    )
    build_id = build["id"]
    attrs = build.get("attributes") or {}

    if attrs.get("expired"):
        raise RuntimeError(f"Build {apple_version} ({build_number}) is already expired in App Store Connect")

    # Export compliance: respect Info.plist declaration; only patch if ASC reports null and explicitly configured.
    if attrs.get("usesNonExemptEncryption") is None and uses_non_exempt_encryption is not None:
        log_fn(f"Setting usesNonExemptEncryption={uses_non_exempt_encryption} on build {build_id}")
        asc_client.patch_build_encryption(build_id, uses_non_exempt_encryption=uses_non_exempt_encryption)

    # TestFlight displays the fixed beta version, so always identify the product build.
    heading = f"Dingo {product_version} (Build {build_number})"
    notes = (what_to_test or "").strip()
    text = f"{heading}\n\n{notes}" if notes else heading
    asc_client.upsert_what_to_test(build_id, what_to_test_locale, text)

    # Only external distribution needs permission to change external notifications.
    desired_auto_notify = bool(distribution == "external-group" and auto_notify_external)
    detail = asc_client.get_build_beta_detail(build_id)
    detail_attrs = detail.get("attributes") or {}
    if distribution == "external-group" and bool(detail_attrs.get("autoNotifyEnabled")) != desired_auto_notify:
        log_fn(f"Setting buildBetaDetail.autoNotifyEnabled={desired_auto_notify}")
        updated = asc_client.patch_build_beta_detail(detail["id"], auto_notify_enabled=desired_auto_notify)
        if updated:
            detail = updated
            detail_attrs = detail.get("attributes") or {}

    group_attached = ""
    review_submitted = False
    note_lines = []

    if distribution == "internal-only":
        group = asc_client.find_beta_group(app_id, "Dingo Internal")
        if (group.get("attributes") or {}).get("isInternalGroup") is not True:
            raise ValueError("Dingo Internal must be an internal TestFlight group")
        if build_id not in asc_client.list_beta_group_build_ids(group["id"]):
            if detail_attrs.get("internalBuildState") == "MISSING_EXPORT_COMPLIANCE":
                raise RuntimeError(
                    f"Build {build_number} uploaded and VALID. Complete export compliance in "
                    "App Store Connect, then rerun only the failed distribution job."
                )
            asc_client.add_build_to_beta_group(group["id"], build_id)
        note_lines.append("Internal group: Dingo Internal.")
        detail = asc_client.get_build_beta_detail(build_id)
    elif distribution == "external-group":
        group = asc_client.find_beta_group(app_id, external_group.strip())
        if (group.get("attributes") or {}).get("isInternalGroup") is not False:
            raise ValueError(
                f"Beta group '{external_group}' is marked as internal in App Store Connect; refusing external distribution"
            )
        group_id = group["id"]
        existing_builds = asc_client.list_beta_group_build_ids(group_id)
        if build_id not in existing_builds:
            log_fn(f"Attaching build {build_number} to external beta group '{external_group}'")
            asc_client.add_build_to_beta_group(group_id, build_id)
        else:
            log_fn(f"Build {build_number} is already attached to external beta group '{external_group}'")
        group_attached = external_group.strip()

        # Re-read beta detail after attaching to observe Apple's exact externalBuildState.
        detail = asc_client.get_build_beta_detail(build_id)
        detail_attrs = detail.get("attributes") or {}
        ext_state = detail_attrs.get("externalBuildState") or "UNKNOWN"

        if ext_state in FAIL_EXTERNAL_STATES:
            raise RuntimeError(
                f"Build {apple_version} ({build_number}) cannot be distributed externally: "
                f"externalBuildState={ext_state}"
            )
        elif ext_state == "READY_FOR_BETA_SUBMISSION":
            if submit_external_review:
                log_fn(f"Submitting build {build_number} for TestFlight Beta App Review (explicitly requested)")
                asc_client.submit_beta_app_review(build_id)
                review_submitted = True
                detail = asc_client.get_build_beta_detail(build_id)
                detail_attrs = detail.get("attributes") or {}
                note_lines.append(
                    "Submitted for Beta App Review. Apple review is asynchronous and not waited on in CI."
                )
            else:
                note_lines.append(
                    f"Attached to external group '{group_attached}', currently READY_FOR_BETA_SUBMISSION. "
                    "Beta App Review was NOT submitted because submit_external_review=false."
                )
        elif ext_state in APPROVED_OR_IN_REVIEW_STATES:
            note_lines.append(
                f"External build state is already {ext_state}; no duplicate Beta App Review submission needed."
            )
        else:
            note_lines.append(f"Observed external build state: {ext_state}.")

    internal_state = (detail.get("attributes") or {}).get("internalBuildState") or "UNKNOWN"
    external_state = (detail.get("attributes") or {}).get("externalBuildState") or "UNKNOWN"

    return {
        "build_id": str(build_id),
        "apple_version": str(apple_version),
        "product_version": str(product_version),
        "build_number": str(build_number),
        "processing_state": "VALID",
        "internal_state": str(internal_state),
        "external_state": str(external_state),
        "auto_notify_enabled": str(bool(detail["attributes"].get("autoNotifyEnabled"))).lower(),
        "external_group_attached": group_attached,
        "review_submitted": str(review_submitted).lower(),
        "notes": note_lines,
    }


def write_summary(result, summary_path):
    lines = [
        "### iOS TestFlight Processing Summary",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Apple version (`CFBundleShortVersionString`) | `{result['apple_version']}` |",
        f"| Build number (`CFBundleVersion`) | `{result['build_number']}` |",
        f"| Product version (`DingoProductVersion`) | `{result['product_version']}` |",
        f"| ASC processing state | `{result['processing_state']}` |",
        f"| Internal TestFlight state | `{result['internal_state']}` |",
        f"| External TestFlight state | `{result['external_state']}` |",
        f"| Auto-notify external testers | `{result['auto_notify_enabled']}` |",
        f"| External group attached | `{result['external_group_attached'] or 'none'}` |",
        f"| Beta App Review submitted | `{result['review_submitted']}` |",
        "",
    ]
    for note in result.get("notes") or []:
        lines.append(f"- {note}")
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def main():
    env = os.environ
    enc_raw = (env.get("DINGO_IOS_USES_NON_EXEMPT_ENCRYPTION") or "").strip().lower()
    if enc_raw in ("true", "false"):
        enc_override = enc_raw == "true"
    elif enc_raw == "":
        enc_override = None
    else:
        raise ValueError("DINGO_IOS_USES_NON_EXEMPT_ENCRYPTION must be 'true', 'false', or empty")

    asc = AscClient(
        key_id=env.get("ASC_KEY_ID", ""),
        issuer_id=env.get("ASC_ISSUER_ID", ""),
        private_key_raw=env.get("ASC_PRIVATE_KEY", ""),
    )

    result = process_and_distribute(
        asc,
        app_id=(env.get("ASC_APP_ID") or "").strip(),
        apple_version=(env.get("APPLE_VERSION") or "0.1.0").strip(),
        product_version=(env.get("PRODUCT_VERSION") or "").strip(),
        build_number=(env.get("IOS_BUILD") or "").strip(),
        distribution=(env.get("INPUT_DISTRIBUTION") or "upload-only").strip(),
        external_group=(env.get("INPUT_EXTERNAL_GROUP") or "").strip(),
        submit_external_review=_parse_bool(env.get("INPUT_SUBMIT_EXTERNAL_REVIEW", "false")),
        auto_notify_external=_parse_bool(env.get("INPUT_AUTO_NOTIFY_EXTERNAL", "false")),
        what_to_test=env.get("INPUT_WHAT_TO_TEST", ""),
        uses_non_exempt_encryption=enc_override,
        poll_interval=int(env.get("ASC_POLL_INTERVAL_SECONDS", "20")),
        timeout_seconds=int(env.get("ASC_PROCESSING_TIMEOUT_SECONDS", "2100")),
    )

    print(
        f"TestFlight finalize complete: build={result['build_number']}, "
        f"processing={result['processing_state']}, internal={result['internal_state']}, "
        f"external={result['external_state']}, review_submitted={result['review_submitted']}"
    )

    summary_path = env.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        write_summary(result, summary_path)

    output_path = env.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as output:
            for key in (
                "build_id", "processing_state", "internal_state",
                "external_state", "review_submitted", "external_group_attached",
            ):
                print(f"{key}={result[key]}", file=output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
