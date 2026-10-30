# ============================================================
# CLOUD SECURITY POSTURE MANAGEMENT SYSTEM (CLOUDGAURD)
# Continuous Security Monitoring Service
# ============================================================

import logging
from typing import Any, Dict, List, Optional
from bson import ObjectId

from app.api.cloud import scan_aws
from app.database.connection import db
from app.models.aws_account import get_all_connected_accounts
from app.services.scan_service import get_latest_account_scan
from app.services.monitoring.change_detector import (
    detect_changes,
    detect_finding_diff,
)
from app.services.notification_service import create_alert
from app.services.scan_job_service import (
    acquire_scan_lock,
    has_active_scan_job,
    release_scan_lock,
)
from app.services.drift_service import (
    extract_snapshots_from_scan,
    bulk_save_resource_snapshots,
    detect_configuration_drift,
    persist_drift_events,
)
from app.models.audit_log import (
    create_audit_log,
    ACTOR_SYSTEM,
    RESULT_SUCCESS,
    RESULT_FAILURE,
    RESULT_INFO,
    RESULT_DENIED,
    EVENT_CONTINUOUS_MONITOR_SCAN_STARTED,
    EVENT_CONTINUOUS_MONITOR_SCAN_COMPLETED,
    EVENT_SECURITY_DRIFT_ALERT_EMITTED,
    EVENT_CONTINUOUS_MONITOR_SKIPPED,
)

logger = logging.getLogger("cloudguardai.continuous_monitor")


def _verify_account_organization_ownership(account: Dict[str, Any]) -> Optional[str]:
    """
    Verify organization/account ownership before processing.
    Never infer organization membership from a user ID alone.
    Fails closed if the organization does not exist, is not active,
    or if active membership / verified ownership cannot be confirmed.
    Returns organization_id if valid, or None if verification fails.
    """
    raw_org_id = account.get("organization_id")
    if not raw_org_id:
        return None

    organization_id = str(raw_org_id).strip()
    if not organization_id:
        return None

    user_id = str(account.get("user_id", "")).strip()

    # 1. Verify organization exists and is active in database
    try:
        org_doc = None
        if ObjectId.is_valid(organization_id):
            org_doc = db.organizations.find_one({"_id": ObjectId(organization_id)})
        if not org_doc:
            org_doc = db.organizations.find_one({"_id": organization_id})
        if not org_doc:
            logger.warning("Organization %s not found in database", organization_id)
            return None

        # Require organization status to be active
        org_status = str(org_doc.get("status", "active")).strip().lower()
        if org_status in ("inactive", "suspended", "disabled", "deleted", "revoked"):
            logger.warning("Organization %s is not active (status=%s)", organization_id, org_status)
            return None
    except Exception as exc:
        logger.warning(
            "Organization verification query failed for org=%s: %s",
            organization_id,
            exc,
        )
        return None

    # 2. Verify active membership for owning user or service identity
    owner_identity = user_id or str(account.get("service_account_id", "") or account.get("service_id", "")).strip()
    if not owner_identity:
        owner_identity = str(org_doc.get("owner_id", "")).strip()

    if not owner_identity:
        logger.warning(
            "Account %s has no user_id, service identity, or organization owner",
            account.get("_id"),
        )
        return None

    try:
        membership = db.organization_members.find_one({
            "organization_id": organization_id,
            "user_id": owner_identity,
            "status": "active",
        })
        if membership:
            role = str(membership.get("role", "")).strip().lower()
            if role and role not in ("owner", "admin", "analyst", "viewer"):
                logger.warning(
                    "User %s has invalid/unsupported role %s in organization %s",
                    owner_identity,
                    role,
                    organization_id,
                )
                return None
            return organization_id

        # Support direct organization owner identity
        org_owner_id = str(org_doc.get("owner_id", "")).strip()
        if org_owner_id and org_owner_id == owner_identity:
            return organization_id

        # Zero-member bypass removed: must have active membership or be verified owner
        logger.warning(
            "Identity %s does not have verified active membership in organization %s",
            owner_identity,
            organization_id,
        )
        return None
    except Exception as exc:
        logger.warning(
            "Membership validation query failed for identity=%s org=%s: %s",
            owner_identity,
            organization_id,
            exc,
        )
        return None


def run_cloud_monitor() -> List[Dict[str, Any]]:
    """
    Execute continuous security monitoring across connected accounts.

    Guarantees:
    1. Reuses existing scan engine and drift service.
    2. Enforces organization ownership before scanning (no user-only inference).
    3. Prevents race conditions with manual scans using atomic scan_job locking.
    4. Provides per-account error isolation with bounded execution.
    5. Records tamper-evident audit logs and deduplicated security notifications.
    """
    logger.info("Continuous security monitoring cycle started")
    print("[INFO] CLOUDGAURD Continuous Monitoring Started")

    from app.services.scan_job_service import is_scan_job_locking_ready
    if not is_scan_job_locking_ready():
        logger.error(
            "Continuous security monitoring cycle aborted: Distributed locking index prerequisite is not verified"
        )
        _record_summary(
            outcome="locking_unavailable",
            total_accounts=0,
            scanned=0,
            skipped=0,
            errors=1,
            alerts=0,
        )
        return []

    monitored_scans: List[Dict[str, Any]] = []
    skipped_active_locks = 0
    ownership_failures = 0
    account_errors = 0
    alerts_emitted = 0

    try:
        accounts = get_all_connected_accounts()
        if not accounts:
            logger.info("No connected AWS accounts found to monitor")
            print("[INFO] No connected AWS accounts found")
            _record_summary(
                outcome="success",
                total_accounts=0,
                scanned=0,
                skipped=0,
                errors=0,
                alerts=0,
            )
            return []

        print(f"[INFO] Monitoring {len(accounts)} connected AWS account(s)")

        for account in accounts:
            account_id = str(account.get("_id", ""))
            user_id = str(account.get("user_id", ""))
            account_name = account.get("account_name", "AWS Account")
            aws_account_id = str(account.get("aws_account_id", "") or "")

            if not account_id or not user_id:
                logger.warning("Skipping malformed account record: missing account_id or user_id")
                continue

            # ====================================================
            # 1. TENANT & OWNERSHIP VERIFICATION
            # ====================================================
            organization_id = _verify_account_organization_ownership(account)
            if not organization_id:
                ownership_failures += 1
                logger.warning(
                    "SECURITY: Skipping account %s (%s): Organization ownership verification failed",
                    account_id,
                    account_name,
                )
                try:
                    create_audit_log(
                        user_id=user_id or "system",
                        organization_id=str(account.get("organization_id") or "unverified"),
                        account_id=account_id,
                        aws_account_id=aws_account_id,
                        event_type=EVENT_CONTINUOUS_MONITOR_SKIPPED,
                        action="TENANT_OWNERSHIP_VERIFICATION",
                        result=RESULT_DENIED,
                        actor_type=ACTOR_SYSTEM,
                        message=f"Continuous monitoring skipped unverified account {account_name}: Organization ownership verification failed",
                        metadata={"account_id": account_id, "reason": "unverified_organization_ownership"},
                    )
                except Exception as audit_err:
                    logger.warning("Failed to record ownership failure audit: %s", audit_err)
                continue

            # ====================================================
            # 2. ATOMIC SCAN-JOB MUTEX / CONCURRENCY LOCK
            # ====================================================
            scan_lock = acquire_scan_lock(
                organization_id=organization_id,
                account_id=account_id,
                user_id=user_id,
                aws_account_id=aws_account_id,
                trigger="continuous_monitor",
            )
            if not scan_lock:
                skipped_active_locks += 1
                logger.info(
                    "CONCURRENCY: Account %s (%s) has an active scan job in progress; skipping scheduled run",
                    account_id,
                    account_name,
                )
                try:
                    create_audit_log(
                        user_id=user_id,
                        organization_id=organization_id,
                        account_id=account_id,
                        aws_account_id=aws_account_id,
                        event_type=EVENT_CONTINUOUS_MONITOR_SKIPPED,
                        action="SCAN_LOCK_ACQUISITION",
                        result=RESULT_INFO,
                        actor_type=ACTOR_SYSTEM,
                        message=f"Continuous monitoring skipped {account_name}: Active scan lock held",
                        metadata={"account_id": account_id, "reason": "active_scan_lock_held"},
                    )
                except Exception as audit_lock_err:
                    logger.warning("Failed to record lock skip audit: %s", audit_lock_err)
                continue

            lock_id = str(scan_lock.get("_id", ""))

            # ====================================================
            # 3. PER-ACCOUNT SCAN EXECUTION
            # ====================================================
            try:
                # Log audit: monitor scan started
                try:
                    create_audit_log(
                        user_id=user_id,
                        organization_id=organization_id,
                        account_id=account_id,
                        aws_account_id=aws_account_id,
                        event_type=EVENT_CONTINUOUS_MONITOR_SCAN_STARTED,
                        action="CONTINUOUS_MONITORING_SCAN",
                        result=RESULT_SUCCESS,
                        actor_type=ACTOR_SYSTEM,
                        message=f"Continuous monitoring scan initiated for {account_name}",
                        metadata={"trigger": "continuous_monitor", "account_name": account_name},
                    )
                except Exception as audit_err:
                    logger.warning("Failed to record start audit log: %s", audit_err)

                # Fetch previous baseline scan for comparison
                old_scan = get_latest_account_scan(user_id, account_id)

                # Execute scan with verified organization context
                worker_user = {
                    "_id": user_id,
                    "user_id": user_id,
                    "organization": organization_id,
                    "organization_id": organization_id,
                }

                new_scan_response = scan_aws(
                    account_id=account_id,
                    current_user=worker_user,
                    trigger="continuous_monitor",
                    job_id=lock_id,
                )

                if not isinstance(new_scan_response, dict):
                    logger.warning("Invalid scan response for account %s", account_id)
                    release_scan_lock(
                        lock_id=lock_id,
                        organization_id=organization_id,
                        success=False,
                        error_message="Invalid scan response",
                    )
                    continue

                new_scan = new_scan_response.get("scan")
                if not new_scan or not isinstance(new_scan, dict):
                    logger.warning("Scan returned no scan data for account %s", account_id)
                    release_scan_lock(
                        lock_id=lock_id,
                        organization_id=organization_id,
                        success=False,
                        error_message="Scan returned no scan data",
                    )
                    continue

                monitored_scans.append(new_scan)

                # ====================================================
                # 4. DRIFT SNAPSHOTS & CONFIGURATION DRIFT
                # ====================================================
                try:
                    snapshots = extract_snapshots_from_scan(
                        new_scan,
                        tenant_id=organization_id,
                        organization_id=organization_id,
                    )
                    if snapshots:
                        bulk_save_resource_snapshots(snapshots)

                    if old_scan and old_scan.get("_id") and new_scan.get("_id"):
                        drift_events = detect_configuration_drift(
                            tenant_id=organization_id,
                            organization_id=organization_id,
                            aws_account_id=aws_account_id,
                            scan_id_new=str(new_scan["_id"]),
                            scan_id_old=str(old_scan["_id"]),
                        )
                        if drift_events:
                            persist_drift_events(drift_events)
                except Exception as drift_err:
                    logger.warning("Drift snapshot/detection error for %s: %s", account_name, drift_err)

                # ====================================================
                # 5. CHANGE DETECTION & FINDING DIFF
                # ====================================================
                if old_scan:
                    changes = detect_changes(old_scan, new_scan)
                    finding_diff = detect_finding_diff(old_scan, new_scan)

                    has_notable_changes = bool(
                        changes
                        or finding_diff.get("new_findings")
                        or finding_diff.get("changed_findings")
                    )

                    if has_notable_changes:
                        alerts_emitted += 1
                        summary_diff = finding_diff.get("summary", {})
                        alert_lines = list(changes)
                        if summary_diff.get("new_count"):
                            alert_lines.append(f"{summary_diff['new_count']} new finding(s) detected")
                        if summary_diff.get("resolved_count"):
                            alert_lines.append(f"{summary_diff['resolved_count']} finding(s) resolved")
                        if summary_diff.get("changed_count"):
                            alert_lines.append(f"{summary_diff['changed_count']} finding(s) modified")

                        alert_severity = "HIGH" if (
                            any("increased" in c.lower() for c in changes)
                            or summary_diff.get("new_count", 0) > 0
                        ) else "MEDIUM"

                        try:
                            create_alert(
                                title="Cloud Security Posture Change Detected",
                                message="\n".join(alert_lines) if alert_lines else "Security posture changed.",
                                severity=alert_severity,
                                user_id=user_id,
                                account_id=account_id,
                                aws_account_id=new_scan.get("aws_account_id") or aws_account_id,
                                account_name=account_name,
                            )
                        except Exception as alert_err:
                            logger.warning("Failed to emit security alert: %s", alert_err)

                        try:
                            create_audit_log(
                                user_id=user_id,
                                organization_id=organization_id,
                                account_id=account_id,
                                aws_account_id=aws_account_id,
                                event_type=EVENT_SECURITY_DRIFT_ALERT_EMITTED,
                                action="SECURITY_DRIFT_ALERT",
                                result=RESULT_SUCCESS,
                                actor_type=ACTOR_SYSTEM,
                                message=f"Security posture change alert emitted for {account_name}",
                                metadata={
                                    "changes": changes,
                                    "finding_summary": summary_diff,
                                    "severity": alert_severity,
                                },
                            )
                        except Exception as audit_alert_err:
                            logger.warning("Failed to record drift alert audit log: %s", audit_alert_err)

                # ====================================================
                # 6. AUDIT: SCAN COMPLETED
                # ====================================================
                try:
                    create_audit_log(
                        user_id=user_id,
                        organization_id=organization_id,
                        account_id=account_id,
                        aws_account_id=aws_account_id,
                        event_type=EVENT_CONTINUOUS_MONITOR_SCAN_COMPLETED,
                        action="CONTINUOUS_MONITORING_SCAN",
                        result=RESULT_SUCCESS,
                        actor_type=ACTOR_SYSTEM,
                        resource_id=str(new_scan.get("_id", "")),
                        message=f"Continuous security monitoring completed successfully for {account_name}",
                        metadata={
                            "trigger": "continuous_monitor",
                            "posture_score": new_scan.get("posture_score"),
                            "findings_count": len(new_scan.get("findings", [])),
                        },
                    )
                except Exception as audit_comp_err:
                    logger.warning("Failed to record completed audit log: %s", audit_comp_err)

                # ====================================================
                # 7. RELEASE SCAN LOCK ON SUCCESS
                # ====================================================
                release_scan_lock(
                    lock_id=lock_id,
                    organization_id=organization_id,
                    success=True,
                    scan_id=str(new_scan.get("_id", "")),
                )

            except Exception as account_error:
                account_errors += 1
                logger.exception("Continuous monitoring failed for account %s: %s", account_name, account_error)
                try:
                    release_scan_lock(
                        lock_id=lock_id,
                        organization_id=organization_id,
                        success=False,
                        error_message=str(account_error),
                    )
                except Exception as lock_err:
                    logger.warning("Failed to release lock on error: %s", lock_err)

                try:
                    create_audit_log(
                        user_id=user_id,
                        organization_id=organization_id,
                        account_id=account_id,
                        aws_account_id=aws_account_id,
                        event_type=EVENT_CONTINUOUS_MONITOR_SCAN_COMPLETED,
                        action="CONTINUOUS_MONITORING_SCAN",
                        result=RESULT_FAILURE,
                        actor_type=ACTOR_SYSTEM,
                        message=f"Continuous security monitoring error for {account_name}: {str(account_error)}",
                        metadata={"error": str(account_error)},
                    )
                except Exception:
                    pass
                continue

        # Overall summary record
        outcome = "success" if account_errors == 0 else ("partial_failure" if monitored_scans else "error")
        _record_summary(
            outcome=outcome,
            total_accounts=len(accounts),
            scanned=len(monitored_scans),
            skipped=skipped_active_locks + ownership_failures,
            errors=account_errors,
            alerts=alerts_emitted,
        )
        print(f"[OK] CLOUDGAURD Continuous Monitoring Completed ({len(monitored_scans)} scanned, {skipped_active_locks} skipped active locks)")
        return monitored_scans

    except Exception as general_err:
        logger.exception("Critical error during continuous monitoring loop: %s", general_err)
        _record_summary(
            outcome="error",
            total_accounts=0,
            scanned=len(monitored_scans),
            skipped=skipped_active_locks,
            errors=account_errors + 1,
            alerts=alerts_emitted,
        )
        return []


def _record_summary(
    outcome: str,
    total_accounts: int,
    scanned: int,
    skipped: int,
    errors: int,
    alerts: int,
) -> None:
    try:
        from app.services.monitoring.scheduler import record_monitoring_run
        record_monitoring_run(
            outcome=outcome,
            summary={
                "total_accounts": total_accounts,
                "scanned_accounts": scanned,
                "skipped_accounts": skipped,
                "errors": errors,
                "alerts_emitted": alerts,
            },
        )
    except Exception as exc:
        logger.warning("Failed to record monitoring run telemetry: %s", exc)