# ============================================================
# CloudGuardAI - Scan Coverage Service
# Authoritative Scan & Check Coverage Tracking Engine
# ============================================================

from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional, Set

logger = logging.getLogger("cloudguardai.scan_coverage")


class CheckStatus:
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    UNVERIFIED = "UNVERIFIED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class CoverageStatus:
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    UNAVAILABLE = "UNAVAILABLE"


# Authorized check definitions per AWS service in CloudGuardAI
REQUIRED_SERVICE_CHECKS: Dict[str, List[str]] = {
    "ec2": [
        "describe_instances",
        "describe_security_groups",
    ],
    "vpc": [
        "describe_vpcs",
        "describe_subnets",
        "describe_security_groups",
        "describe_route_tables",
        "describe_internet_gateways",
        "describe_nat_gateways",
        "describe_vpc_endpoints",
    ],
    "s3": [
        "list_buckets",
        "get_public_access_block",
        "get_bucket_policy",
        "get_bucket_encryption",
        "get_bucket_acl",
        "get_bucket_logging",
    ],
    "rds": [
        "describe_db_instances",
        "describe_db_clusters",
    ],
    "cloudtrail": [
        "describe_trails",
        "get_trail_status",
    ],
    "iam": [
        "list_users",
    ],
    "lambda": [
        "list_functions",
    ],
    "kms": [
        "list_keys",
    ],
}


class ScanCoverageTracker:
    """
    Tracks and evaluates check-by-check execution honesty for an AWS scan.

    Principles:
    1. Coverage is COMPLETE only when every required check in the active scope
       has executed successfully (or is explicitly documented as NOT_APPLICABLE).
    2. Any skipped, unverified, or failed check forces coverage to PARTIAL or FAILED.
    3. AccessDenied or service exceptions are NEVER treated as clean results or zero inventory.
    4. Not-applicable checks require an explicit documented reason.
    5. Only services that reach 100% COMPLETE status are emitted in evaluated_services,
       preventing finding reconcilers from resolving findings on incomplete or failed checks.
    """

    def __init__(self, scoped_services: Optional[Iterable[str]] = None):
        self.all_supported_services = list(REQUIRED_SERVICE_CHECKS.keys())

        if scoped_services is not None:
            self.active_services = {
                str(s).strip().lower()
                for s in scoped_services
                if str(s).strip().lower() in REQUIRED_SERVICE_CHECKS
            }
        else:
            self.active_services = set(self.all_supported_services)

        # check_data: service -> check_name -> {status, records_count, error, error_code, reason}
        self.checks: Dict[str, Dict[str, Dict[str, Any]]] = {}

        for svc, req_checks in REQUIRED_SERVICE_CHECKS.items():
            self.checks[svc] = {}
            if svc in self.active_services:
                for chk in req_checks:
                    self.checks[svc][chk] = {
                        "status": CheckStatus.UNVERIFIED,
                        "records_count": None,
                        "error": None,
                        "error_code": None,
                        "reason": "Check initialized but not yet executed",
                    }
            else:
                for chk in req_checks:
                    self.checks[svc][chk] = {
                        "status": CheckStatus.SKIPPED,
                        "records_count": None,
                        "error": None,
                        "error_code": None,
                        "reason": "Service not in requested scan scope",
                    }

    def record_success(
        self,
        service: str,
        check_name: str,
        records_count: Optional[int] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        svc = str(service).strip().lower()
        if svc not in self.checks:
            self.checks[svc] = {}
        self.checks[svc][check_name] = {
            "status": CheckStatus.SUCCESS,
            "records_count": records_count,
            "error": None,
            "error_code": None,
            "reason": None,
            "details": details or {},
        }

    def record_failed(
        self,
        service: str,
        check_name: str,
        error: str,
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        svc = str(service).strip().lower()
        if svc not in self.checks:
            self.checks[svc] = {}
        self.checks[svc][check_name] = {
            "status": CheckStatus.FAILED,
            "records_count": 0,
            "error": str(error),
            "error_code": error_code or "CHECK_EXECUTION_FAILURE",
            "reason": f"Execution failed: {error}",
            "details": details or {},
        }

    def record_skipped(
        self,
        service: str,
        check_name: str,
        reason: str,
    ) -> None:
        svc = str(service).strip().lower()
        if svc not in self.checks:
            self.checks[svc] = {}
        self.checks[svc][check_name] = {
            "status": CheckStatus.SKIPPED,
            "records_count": None,
            "error": None,
            "error_code": None,
            "reason": str(reason),
        }

    def record_unverified(
        self,
        service: str,
        check_name: str,
        reason: str,
    ) -> None:
        svc = str(service).strip().lower()
        if svc not in self.checks:
            self.checks[svc] = {}
        self.checks[svc][check_name] = {
            "status": CheckStatus.UNVERIFIED,
            "records_count": None,
            "error": None,
            "error_code": None,
            "reason": str(reason),
        }

    def record_not_applicable(
        self,
        service: str,
        check_name: str,
        reason: str,
    ) -> None:
        svc = str(service).strip().lower()
        if svc not in self.checks:
            self.checks[svc] = {}
        self.checks[svc][check_name] = {
            "status": CheckStatus.NOT_APPLICABLE,
            "records_count": 0,
            "error": None,
            "error_code": None,
            "reason": str(reason),
        }

    def evaluate_service(self, service: str) -> Dict[str, Any]:
        """
        Evaluate the coverage status of a single service.
        """
        svc = str(service).strip().lower()
        if svc not in self.active_services:
            return {
                "service": svc,
                "status": CheckStatus.SKIPPED,
                "evaluated": False,
                "reason": "Service not in requested scan scope",
                "checks": self.checks.get(svc, {}),
            }

        checks_map = self.checks.get(svc, {})
        req_checks = REQUIRED_SERVICE_CHECKS.get(svc, list(checks_map.keys()))

        has_failed = False
        has_skipped = False
        has_unverified = False
        has_success = False

        for chk in req_checks:
            chk_data = checks_map.get(chk)
            if not chk_data:
                has_unverified = True
                continue
            st = chk_data.get("status")
            if st == CheckStatus.FAILED:
                has_failed = True
            elif st == CheckStatus.SKIPPED:
                has_skipped = True
            elif st == CheckStatus.UNVERIFIED:
                has_unverified = True
            elif st in (CheckStatus.SUCCESS, CheckStatus.NOT_APPLICABLE):
                has_success = True

        if has_failed and not has_success:
            svc_status = CoverageStatus.FAILED
            evaluated = False
        elif has_failed or has_skipped or has_unverified:
            svc_status = CoverageStatus.PARTIAL
            evaluated = False
        elif has_success:
            svc_status = CoverageStatus.COMPLETE
            evaluated = True
        else:
            svc_status = CoverageStatus.FAILED
            evaluated = False

        return {
            "service": svc,
            "status": svc_status,
            "evaluated": evaluated,
            "checks": checks_map,
        }

    def build_coverage_report(self) -> Dict[str, Any]:
        """
        Produce authoritative full scan coverage report.
        """
        total_checks = 0
        successful_checks = 0
        failed_checks = 0
        skipped_checks = 0
        unverified_checks = 0
        not_applicable_checks = 0

        services_report: Dict[str, Any] = {}
        evaluated_services_for_reconciler: Set[str] = set()

        all_active_complete = True
        any_active_success = False
        all_active_failed = True

        for svc in sorted(list(self.active_services)):
            svc_eval = self.evaluate_service(svc)
            services_report[svc] = svc_eval

            status = svc_eval["status"]
            if status == CoverageStatus.COMPLETE:
                any_active_success = True
                all_active_failed = False
                # Authoritative reconciler eligibility: only fully complete services
                evaluated_services_for_reconciler.add(svc.upper())
            elif status == CoverageStatus.PARTIAL:
                all_active_complete = False
                all_active_failed = False
                any_active_success = True
            elif status == CoverageStatus.FAILED:
                all_active_complete = False
            else:
                all_active_complete = False

            for chk_name, chk_info in svc_eval["checks"].items():
                total_checks += 1
                c_st = chk_info.get("status")
                if c_st == CheckStatus.SUCCESS:
                    successful_checks += 1
                elif c_st == CheckStatus.FAILED:
                    failed_checks += 1
                elif c_st == CheckStatus.SKIPPED:
                    skipped_checks += 1
                elif c_st == CheckStatus.UNVERIFIED:
                    unverified_checks += 1
                elif c_st == CheckStatus.NOT_APPLICABLE:
                    not_applicable_checks += 1

        # Also populate skipped non-active services in the report for full visibility
        for svc in sorted(list(set(self.all_supported_services) - self.active_services)):
            services_report[svc] = self.evaluate_service(svc)

        if not self.active_services or all_active_failed:
            overall_status = CoverageStatus.FAILED
        elif all_active_complete:
            overall_status = CoverageStatus.COMPLETE
        else:
            overall_status = CoverageStatus.PARTIAL

        return {
            "status": overall_status,
            "is_complete": overall_status == CoverageStatus.COMPLETE,
            "active_services": sorted(list(self.active_services)),
            "evaluated_services": sorted(list(evaluated_services_for_reconciler)),
            "summary": {
                "total_checks": total_checks,
                "successful_checks": successful_checks,
                "failed_checks": failed_checks,
                "skipped_checks": skipped_checks,
                "unverified_checks": unverified_checks,
                "not_applicable_checks": not_applicable_checks,
            },
            "services": services_report,
        }
