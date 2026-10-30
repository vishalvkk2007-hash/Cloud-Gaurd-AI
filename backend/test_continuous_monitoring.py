# ============================================================
# CLOUD SECURITY POSTURE MANAGEMENT SYSTEM (CLOUDGAURD)
# Continuous Security Monitoring Offline Test Suite
# Phase 9 Risk Remediation Tests
# ============================================================

import os
import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, patch
from bson import ObjectId
from pymongo.errors import DuplicateKeyError
from fastapi.testclient import TestClient

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_NAME", "cloudguardai_test")

from app.main import app
from app.services.monitoring.scheduler import (
    DEFAULT_MONITORING_INTERVAL_MINUTES,
    MIN_INTERVAL_MINUTES,
    MAX_INTERVAL_MINUTES,
    get_monitoring_status,
    record_monitoring_run,
    update_monitoring_interval,
    _resolve_configured_interval,
    scheduler,
)
from app.services.monitoring.change_detector import (
    detect_changes,
    detect_finding_diff,
)
from app.services.monitoring.cloud_monitor import (
    run_cloud_monitor,
    _verify_account_organization_ownership,
)
from app.services.scan_job_service import (
    acquire_scan_lock,
    release_scan_lock,
    has_active_scan_job,
    create_scan_job,
    recover_stale_scan_jobs,
    STATUS_RUNNING,
    STATUS_QUEUED,
    STATUS_COMPLETED,
    STATUS_FAILED,
)
from app.models.audit_log import (
    EVENT_CONTINUOUS_MONITOR_SCAN_STARTED,
    EVENT_CONTINUOUS_MONITOR_SCAN_COMPLETED,
    EVENT_SECURITY_DRIFT_ALERT_EMITTED,
    EVENT_CONTINUOUS_MONITOR_SKIPPED,
    ALLOWED_EVENT_TYPES,
)


class TestContinuousMonitoringScheduler(unittest.TestCase):
    """Test background scheduler configuration, status tracking, defensive interval parsing and clamping."""

    def test_interval_clamping(self):
        self.assertEqual(_resolve_configured_interval(30), 30)
        self.assertEqual(_resolve_configured_interval(2), 5)  # minimum 5m
        self.assertEqual(_resolve_configured_interval(2000), 1440)  # maximum 24h
        self.assertEqual(_resolve_configured_interval(None), DEFAULT_MONITORING_INTERVAL_MINUTES)

    def test_defensive_interval_resolution_with_invalid_inputs(self):
        """RISK 2: Verify defensive handling of invalid strings, types, None, and floats."""
        self.assertEqual(_resolve_configured_interval("invalid_string"), DEFAULT_MONITORING_INTERVAL_MINUTES)
        self.assertEqual(_resolve_configured_interval([1, 2, 3]), DEFAULT_MONITORING_INTERVAL_MINUTES)
        self.assertEqual(_resolve_configured_interval({"minutes": 10}), DEFAULT_MONITORING_INTERVAL_MINUTES)
        self.assertEqual(_resolve_configured_interval("  45  "), 45)
        self.assertEqual(_resolve_configured_interval("15.5"), 15)
        self.assertEqual(_resolve_configured_interval(-10), MIN_INTERVAL_MINUTES)
        self.assertEqual(_resolve_configured_interval(10000), MAX_INTERVAL_MINUTES)

    def test_monitoring_status_reporting(self):
        record_monitoring_run("success", {"scanned_accounts": 2, "errors": 0})
        status = get_monitoring_status()
        self.assertIn("is_running", status)
        self.assertIn("interval_minutes", status)
        self.assertEqual(status["last_outcome"], "success")
        self.assertEqual(status["last_summary"]["scanned_accounts"], 2)

    def test_monitoring_status_with_organization(self):
        org_id = str(ObjectId())
        with patch("app.models.aws_account.get_organization_accounts") as mock_get_acc:
            mock_get_acc.return_value = [
                {"_id": str(ObjectId()), "status": "connected"},
                {"_id": str(ObjectId()), "status": "disconnected"},
            ]
            status = get_monitoring_status(organization_id=org_id)
            self.assertEqual(status["organization_id"], org_id)
            self.assertEqual(status["connected_accounts_count"], 1)

    def test_update_monitoring_interval(self):
        new_interval = update_monitoring_interval(15)
        self.assertEqual(new_interval, 15)
        status = get_monitoring_status()
        self.assertEqual(status["interval_minutes"], 15)
        # Reset back to 30
        update_monitoring_interval(30)

    def test_update_interval_preserves_unrelated_jobs(self):
        """RISK 2: Rescheduling monitoring job must not stop or touch unrelated scheduler jobs."""
        with patch.object(scheduler, "reschedule_job") as mock_reschedule, \
             patch.object(scheduler, "get_job") as mock_get_job, \
             patch.object(type(scheduler), "running", new_callable=unittest.mock.PropertyMock) as mock_running:

            mock_running.return_value = True
            mock_security_job = MagicMock()
            mock_get_job.return_value = mock_security_job

            res = update_monitoring_interval("20")
            self.assertEqual(res, 20)
            # Verify ONLY aws_security_monitor was rescheduled
            mock_reschedule.assert_called_once_with(
                "aws_security_monitor",
                trigger="interval",
                minutes=20,
            )


class TestTenantOwnershipAndLocking(unittest.TestCase):
    """Test strict organization ownership verification and fail-closed validation."""

    def test_missing_organization_id_rejected(self):
        account = {
            "_id": str(ObjectId()),
            "user_id": str(ObjectId()),
            "organization_id": None,
        }
        self.assertIsNone(_verify_account_organization_ownership(account))

    def test_nonexistent_organization_rejected(self):
        account = {
            "_id": str(ObjectId()),
            "user_id": str(ObjectId()),
            "organization_id": str(ObjectId()),
        }
        with patch("app.services.monitoring.cloud_monitor.db") as mock_db:
            mock_db.organizations.find_one.return_value = None
            mock_db.organization_members.find_one.return_value = None
            self.assertIsNone(_verify_account_organization_ownership(account))

    def test_inactive_organization_status_rejected(self):
        """RISK 3: Accounts belonging to suspended or inactive organizations must fail closed."""
        org_id = str(ObjectId())
        user_id = str(ObjectId())
        account = {
            "_id": str(ObjectId()),
            "user_id": user_id,
            "organization_id": org_id,
        }
        with patch("app.services.monitoring.cloud_monitor.db") as mock_db:
            mock_db.organizations.find_one.return_value = {
                "_id": ObjectId(org_id),
                "name": "Suspended Org",
                "status": "suspended",
            }
            self.assertIsNone(_verify_account_organization_ownership(account))

    def test_zero_member_organization_rejected_without_verified_owner(self):
        """RISK 3: Zero-member bypass removed; unverified users fail closed."""
        org_id = str(ObjectId())
        user_id = str(ObjectId())
        account = {
            "_id": str(ObjectId()),
            "user_id": user_id,
            "organization_id": org_id,
        }
        with patch("app.services.monitoring.cloud_monitor.db") as mock_db:
            # Org is active but has a different owner
            mock_db.organizations.find_one.return_value = {
                "_id": ObjectId(org_id),
                "name": "Acme Org",
                "status": "active",
                "owner_id": str(ObjectId()),
            }
            mock_db.organization_members.find_one.return_value = None  # No member record
            self.assertIsNone(_verify_account_organization_ownership(account))

    def test_organization_owner_without_member_doc_verified(self):
        """RISK 3: Legitimate organization owner is recognized even if stored directly on org_doc."""
        org_id = str(ObjectId())
        owner_id = str(ObjectId())
        account = {
            "_id": str(ObjectId()),
            "user_id": owner_id,
            "organization_id": org_id,
        }
        with patch("app.services.monitoring.cloud_monitor.db") as mock_db:
            mock_db.organizations.find_one.return_value = {
                "_id": ObjectId(org_id),
                "name": "Acme Org",
                "status": "active",
                "owner_id": owner_id,
            }
            mock_db.organization_members.find_one.return_value = None
            verified_org = _verify_account_organization_ownership(account)
            self.assertEqual(verified_org, org_id)

    def test_inactive_organization_member_rejected(self):
        org_id = str(ObjectId())
        user_id = str(ObjectId())
        account = {
            "_id": str(ObjectId()),
            "user_id": user_id,
            "organization_id": org_id,
        }
        with patch("app.services.monitoring.cloud_monitor.db") as mock_db:
            mock_db.organizations.find_one.return_value = {
                "_id": ObjectId(org_id),
                "name": "Acme Org",
                "status": "active",
                "owner_id": str(ObjectId()),
            }
            mock_db.organization_members.find_one.return_value = None  # not active member
            self.assertIsNone(_verify_account_organization_ownership(account))

    def test_valid_active_member_verified(self):
        org_id = str(ObjectId())
        user_id = str(ObjectId())
        account = {
            "_id": str(ObjectId()),
            "user_id": user_id,
            "organization_id": org_id,
        }
        with patch("app.services.monitoring.cloud_monitor.db") as mock_db:
            mock_db.organizations.find_one.return_value = {
                "_id": ObjectId(org_id),
                "name": "Acme Org",
                "status": "active",
            }
            mock_db.organization_members.find_one.return_value = {
                "organization_id": org_id,
                "user_id": user_id,
                "status": "active",
                "role": "admin",
            }
            verified_org = _verify_account_organization_ownership(account)
            self.assertEqual(verified_org, org_id)

    def test_has_active_scan_job_mutex(self):
        org_id = "org-test-123"
        account_id = "acc-test-456"
        with patch("app.services.scan_job_service.COLLECTION") as mock_col:
            mock_col.find_one.return_value = {"status": "running"}
            self.assertTrue(has_active_scan_job(org_id, account_id))

            mock_col.find_one.return_value = None
            self.assertFalse(has_active_scan_job(org_id, account_id))


class TestScanLockMutualExclusion(unittest.TestCase):
    """RISK 1: Test shared atomic scan lock mutual exclusion between manual and scheduled scans."""

    def test_scheduled_scan_lock_blocks_manual_scan_creation(self):
        """When continuous monitor holds scan lock, manual scan creation must be rejected."""
        org_id = "org-mutual-1"
        account_id = "acc-mutual-1"
        user_id = "usr-mutual-1"

        with patch("app.services.scan_job_service.COLLECTION") as mock_col:
            # Simulate active lock document in COLLECTION
            mock_col.find_one.return_value = {
                "_id": ObjectId(),
                "organization_id": org_id,
                "account_id": account_id,
                "active_job_key": f"{org_id}:{account_id}",
                "status": STATUS_RUNNING,
                "trigger": "continuous_monitor",
            }

            with self.assertRaises(ValueError) as ctx:
                create_scan_job(
                    organization_id=org_id,
                    user_id=user_id,
                    account_id=account_id,
                )
            self.assertIn("A scan is already active", str(ctx.exception))

    def test_manual_scan_job_blocks_scheduled_scan_lock(self):
        """When manual scan job is active, scheduled scan acquire_scan_lock must return None."""
        org_id = "org-mutual-2"
        account_id = "acc-mutual-2"
        user_id = "usr-mutual-2"

        with patch("app.services.scan_job_service.COLLECTION") as mock_col:
            # Simulate DuplicateKeyError from MongoDB unique index
            mock_col.insert_one.side_effect = DuplicateKeyError("E11000 duplicate key error")
            mock_col.find_one.return_value = None  # stale recovery finds no expired job

            lock = acquire_scan_lock(
                organization_id=org_id,
                account_id=account_id,
                user_id=user_id,
                trigger="continuous_monitor",
            )
            self.assertIsNone(lock)

    def test_concurrent_lock_acquisition_allows_at_most_one(self):
        """Two concurrent acquire_scan_lock calls on same account must permit at most one winner."""
        org_id = "org-mutual-3"
        account_id = "acc-mutual-3"
        user_id = "usr-mutual-3"

        with patch("app.services.scan_job_service.COLLECTION") as mock_col:
            first_id = ObjectId()
            # First insert succeeds; second insert raises DuplicateKeyError
            mock_col.insert_one.side_effect = [
                MagicMock(inserted_id=first_id),
                DuplicateKeyError("E11000 duplicate key error"),
            ]
            mock_col.find_one.return_value = None

            lock1 = acquire_scan_lock(org_id, account_id, user_id)
            lock2 = acquire_scan_lock(org_id, account_id, user_id)

            self.assertIsNotNone(lock1)
            self.assertEqual(lock1["_id"], str(first_id))
            self.assertIsNone(lock2)

    def test_lock_release_clears_active_job_key(self):
        """Releasing scan lock on success or failure sets terminal status and clears active_job_key."""
        lock_id = str(ObjectId())
        org_id = "org-mutual-4"

        with patch("app.services.scan_job_service.COLLECTION") as mock_col:
            mock_col.find_one_and_update.return_value = {
                "_id": ObjectId(lock_id),
                "organization_id": org_id,
                "status": STATUS_COMPLETED,
                "active_job_key": None,
            }

            res = release_scan_lock(
                lock_id=lock_id,
                organization_id=org_id,
                success=True,
                scan_id="scan-xyz",
            )
            self.assertIsNotNone(res)
            self.assertEqual(res["status"], STATUS_COMPLETED)
            self.assertIsNone(res["active_job_key"])

            # Verify update document in mock call
            call_args = mock_col.find_one_and_update.call_args[0]
            update_dict = call_args[1]["$set"]
            self.assertEqual(update_dict["status"], STATUS_COMPLETED)
            self.assertIsNone(update_dict["active_job_key"])

    def test_stale_lock_recovery_invoked(self):
        """acquire_scan_lock calls recover_stale_scan_jobs before inserting new lock."""
        org_id = "org-mutual-5"
        account_id = "acc-mutual-5"
        user_id = "usr-mutual-5"

        with patch("app.services.scan_job_service.recover_stale_scan_jobs") as mock_recover, \
             patch("app.services.scan_job_service.COLLECTION") as mock_col:

            mock_col.insert_one.return_value = MagicMock(inserted_id=ObjectId())

            acquire_scan_lock(org_id, account_id, user_id, stale_timeout_seconds=300)
            mock_recover.assert_called_once_with(stale_after_seconds=300)


class TestFindingDiffDetection(unittest.TestCase):
    """Test fine-grained finding diff detection (new, resolved, modified)."""

    def test_detect_new_and_resolved_findings(self):
        old_scan = {
            "findings": [
                {"id": "F-1", "service": "S3", "resource": "bucket-a", "severity": "HIGH", "status": "FAIL"},
                {"id": "F-2", "service": "IAM", "resource": "user-root", "severity": "CRITICAL", "status": "FAIL"},
            ]
        }
        new_scan = {
            "findings": [
                # F-1 resolved (missing)
                # F-2 modified severity from CRITICAL to HIGH
                {"id": "F-2", "service": "IAM", "resource": "user-root", "severity": "HIGH", "status": "FAIL"},
                # F-3 new finding
                {"id": "F-3", "service": "EC2", "resource": "sg-1234", "severity": "MEDIUM", "status": "FAIL"},
            ]
        }

        diff = detect_finding_diff(old_scan, new_scan)
        self.assertEqual(diff["summary"]["new_count"], 1)
        self.assertEqual(diff["summary"]["resolved_count"], 1)
        self.assertEqual(diff["summary"]["changed_count"], 1)
        self.assertEqual(diff["new_findings"][0]["id"], "F-3")
        self.assertEqual(diff["resolved_findings"][0]["id"], "F-1")
        self.assertEqual(diff["changed_findings"][0]["previous_severity"], "CRITICAL")
        self.assertEqual(diff["changed_findings"][0]["current_severity"], "HIGH")

    def test_first_scan_reports_all_new(self):
        new_scan = {
            "findings": [
                {"id": "F-1", "severity": "HIGH"},
                {"id": "F-2", "severity": "LOW"},
            ]
        }
        diff = detect_finding_diff(None, new_scan)
        self.assertEqual(diff["summary"]["new_count"], 2)
        self.assertEqual(diff["summary"]["resolved_count"], 0)


class TestContinuousMonitorExecution(unittest.TestCase):
    """Test full continuous monitor execution loop with atomic locking and error isolation."""

    @patch("app.services.monitoring.cloud_monitor.get_all_connected_accounts")
    @patch("app.services.monitoring.cloud_monitor._verify_account_organization_ownership")
    @patch("app.services.monitoring.cloud_monitor.acquire_scan_lock")
    @patch("app.services.monitoring.cloud_monitor.release_scan_lock")
    @patch("app.services.monitoring.cloud_monitor.scan_aws")
    @patch("app.services.monitoring.cloud_monitor.get_latest_account_scan")
    @patch("app.services.monitoring.cloud_monitor.create_audit_log")
    @patch("app.services.monitoring.cloud_monitor.create_alert")
    @patch("app.services.monitoring.cloud_monitor.extract_snapshots_from_scan")
    @patch("app.services.monitoring.cloud_monitor.detect_configuration_drift")
    def test_successful_monitoring_cycle(
        self,
        mock_detect_drift,
        mock_extract_snaps,
        mock_alert,
        mock_audit,
        mock_latest_scan,
        mock_scan_aws,
        mock_release_lock,
        mock_acquire_lock,
        mock_verify_org,
        mock_get_accounts,
    ):
        org_id = str(ObjectId())
        user_id = str(ObjectId())
        acc_id = str(ObjectId())
        lock_id = str(ObjectId())

        mock_get_accounts.return_value = [
            {
                "_id": acc_id,
                "user_id": user_id,
                "organization_id": org_id,
                "account_name": "Production Account",
                "aws_account_id": "111122223333",
            }
        ]
        mock_verify_org.return_value = org_id
        mock_acquire_lock.return_value = {"_id": lock_id, "status": STATUS_RUNNING}

        old_scan = {
            "_id": str(ObjectId()),
            "posture_score": 75.0,
            "risk_points": 25.0,
            "findings": [],
        }
        new_scan = {
            "_id": str(ObjectId()),
            "posture_score": 50.0,
            "risk_points": 50.0,
            "findings": [{"id": "F-NEW", "service": "S3", "severity": "HIGH", "status": "FAIL"}],
        }

        mock_latest_scan.return_value = old_scan
        mock_scan_aws.return_value = {"status": "success", "scan": new_scan}
        mock_extract_snaps.return_value = []
        mock_detect_drift.return_value = []

        scans = run_cloud_monitor()

        self.assertEqual(len(scans), 1)
        mock_acquire_lock.assert_called_once()
        mock_scan_aws.assert_called_once()
        self.assertEqual(mock_scan_aws.call_args[1].get("trigger"), "continuous_monitor")
        self.assertEqual(mock_scan_aws.call_args[1].get("job_id"), lock_id)
        mock_release_lock.assert_called_once_with(
            lock_id=lock_id,
            organization_id=org_id,
            success=True,
            scan_id=str(new_scan["_id"]),
        )
        mock_alert.assert_called_once()
        self.assertTrue(mock_audit.called)

    @patch("app.services.monitoring.cloud_monitor.get_all_connected_accounts")
    @patch("app.services.monitoring.cloud_monitor._verify_account_organization_ownership")
    @patch("app.services.monitoring.cloud_monitor.acquire_scan_lock")
    @patch("app.services.monitoring.cloud_monitor.scan_aws")
    @patch("app.services.monitoring.cloud_monitor.create_audit_log")
    def test_active_scan_mutex_skips_account(
        self,
        mock_audit,
        mock_scan_aws,
        mock_acquire_lock,
        mock_verify_org,
        mock_get_accounts,
    ):
        org_id = str(ObjectId())
        acc_id = str(ObjectId())

        mock_get_accounts.return_value = [
            {
                "_id": acc_id,
                "user_id": str(ObjectId()),
                "organization_id": org_id,
                "account_name": "Busy Account",
            }
        ]
        mock_verify_org.return_value = org_id
        mock_acquire_lock.return_value = None  # Lock held!

        scans = run_cloud_monitor()
        self.assertEqual(len(scans), 0)
        mock_scan_aws.assert_not_called()
        # Verify skip audit event was recorded
        mock_audit.assert_called_once()
        self.assertEqual(mock_audit.call_args[1].get("event_type"), EVENT_CONTINUOUS_MONITOR_SKIPPED)

    @patch("app.services.monitoring.cloud_monitor.get_all_connected_accounts")
    @patch("app.services.monitoring.cloud_monitor._verify_account_organization_ownership")
    @patch("app.services.monitoring.cloud_monitor.acquire_scan_lock")
    @patch("app.services.monitoring.cloud_monitor.release_scan_lock")
    @patch("app.services.monitoring.cloud_monitor.scan_aws")
    @patch("app.services.monitoring.cloud_monitor.get_latest_account_scan")
    def test_account_failure_isolation(
        self,
        mock_latest_scan,
        mock_scan_aws,
        mock_release_lock,
        mock_acquire_lock,
        mock_verify_org,
        mock_get_accounts,
    ):
        org_id = str(ObjectId())
        acc_fail = str(ObjectId())
        acc_ok = str(ObjectId())

        mock_get_accounts.return_value = [
            {"_id": acc_fail, "user_id": str(ObjectId()), "organization_id": org_id, "account_name": "Failing Account"},
            {"_id": acc_ok, "user_id": str(ObjectId()), "organization_id": org_id, "account_name": "Healthy Account"},
        ]
        mock_verify_org.return_value = org_id
        mock_acquire_lock.side_effect = [
            {"_id": "lock-fail", "status": STATUS_RUNNING},
            {"_id": "lock-ok", "status": STATUS_RUNNING},
        ]

        # First account throws; second account succeeds
        mock_scan_aws.side_effect = [
            RuntimeError("AWS STS AssumeRole AccessDenied"),
            {"status": "success", "scan": {"_id": "scan-ok", "findings": []}},
        ]
        mock_latest_scan.return_value = None

        scans = run_cloud_monitor()
        # Ensure failure in first account did not abort second account
        self.assertEqual(len(scans), 1)
        self.assertEqual(scans[0]["_id"], "scan-ok")
        # Verify lock was released for both accounts
        self.assertEqual(mock_release_lock.call_count, 2)
        # First was released with failure, second with success
        self.assertFalse(mock_release_lock.call_args_list[0][1]["success"])
        self.assertTrue(mock_release_lock.call_args_list[1][1]["success"])


class TestMonitoringStatusAPI(unittest.TestCase):
    """Test /cloud/monitoring/status API endpoint authorization and payload."""

    def setUp(self):
        self.client = TestClient(app)
        self.org_id = str(ObjectId())
        self.user_id = str(ObjectId())

    def test_monitoring_status_unauthorized(self):
        res = self.client.get("/cloud/monitoring/status")
        self.assertEqual(res.status_code, 401)

    def test_monitoring_status_authorized(self):
        from app.middleware.auth_middleware import verify_token

        mock_user = {
            "_id": self.user_id,
            "organization": self.org_id,
            "role": "admin",
        }
        app.dependency_overrides[verify_token] = lambda: mock_user

        try:
            with patch("app.models.aws_account.get_organization_accounts") as mock_org_acc:
                mock_org_acc.return_value = [
                    {"_id": "acc-1", "status": "connected"},
                ]
                res = self.client.get("/cloud/monitoring/status")
                self.assertEqual(res.status_code, 200)
                data = res.json()
                self.assertEqual(data["status"], "success")
                self.assertIn("monitoring", data)
                self.assertEqual(data["monitoring"]["organization_id"], self.org_id)
                self.assertEqual(data["monitoring"]["connected_accounts_count"], 1)
        finally:
            app.dependency_overrides.clear()

    def test_monitoring_audit_event_constants_registered(self):
        self.assertIn(EVENT_CONTINUOUS_MONITOR_SCAN_STARTED, ALLOWED_EVENT_TYPES)
        self.assertIn(EVENT_CONTINUOUS_MONITOR_SCAN_COMPLETED, ALLOWED_EVENT_TYPES)
        self.assertIn(EVENT_SECURITY_DRIFT_ALERT_EMITTED, ALLOWED_EVENT_TYPES)
        self.assertIn(EVENT_CONTINUOUS_MONITOR_SKIPPED, ALLOWED_EVENT_TYPES)


if __name__ == "__main__":
    unittest.main()
