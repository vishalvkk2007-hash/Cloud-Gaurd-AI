from fastapi import APIRouter, Depends

from app.services.scan_service import get_all_scans
from app.middleware.auth_middleware import verify_token


router = APIRouter()


# ============================================================
# CLOUDGUARD AI - DASHBOARD API
# Optimized Version
#
# IMPORTANT:
# - Only ONE database read is performed.
# - Statistics are calculated from the same scan data.
# - This removes the duplicate get_all_scans() call.
# - Projection limits MongoDB response to required fields.
# ============================================================


@router.get("")
@router.get("/")
def dashboard(
    current_user=Depends(verify_token)
):

    # ========================================================
    # GET USER ID & ORGANIZATION
    # ========================================================

    user_id = str(
        current_user.get("_id")
        or current_user.get("id")
        or current_user.get("user_id")
        or ""
    )

    organization_id = (
        current_user.get("organization")
        or current_user.get("organization_id")
    )
    if organization_id:
        organization_id = str(organization_id).strip()

    if not user_id:

        return {
            "total_scans": 0,
            "latest_risk_score": 0,
            "average_risk_score": 0,
            "security_level": "Unknown",
            "aws_accounts": 0,

            "total_resources": 0,
            "total_findings": 0,
            "critical_findings": 0,
            "compliance_score": 100,

            "highest_risk": 0,
            "lowest_risk": 0,
            "average_risk": 0,
            "critical_scans": 0,

            "risk_trend": [],
            "severity_distribution": {
                "CRITICAL": 0,
                "HIGH": 0,
                "MEDIUM": 0,
                "LOW": 0,
                "INFO": 0,
            },

            "resource_distribution": {
                "ec2": 0,
                "s3": 0,
                "iam": 0,
                "rds": 0,
                "vpc": 0,
                "cloudtrail": 0,
            },

            "recent_scans": [],
            "latest_scan": None,
        }


    # ========================================================
    # ONE DATABASE QUERY ONLY
    # ========================================================
    #
    # Projection:
    # Return only fields required by this dashboard.
    # ========================================================

    scans = get_all_scans(
        user_id,
        projection={
            "_id": 1,
            "account": 1,
            "account_id": 1,
            "aws_account_id": 1,
            "account_name": 1,
            "risk_score": 1,
            "security_level": 1,
            "resources": 1,
            "findings": 1,
            "scan_time": 1,
            "status": 1,
            "coverage": 1,
            "service_coverage": 1,
            "failed_regions": 1,
            "regional_failures": 1,
            "regions_searched": 1,
            "timestamp": 1,
        },
        limit=20,
        organization_id=organization_id,
    )


    # ========================================================
    # DEFAULT VALUES
    # ========================================================

    highest_risk = 0
    lowest_risk = 0
    average_risk = 0

    critical_scans = 0

    risk_trend = []
    recent_scans = []

    severity = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
    }

    resources = {
        "ec2": 0,
        "s3": 0,
        "iam": 0,
        "rds": 0,
        "vpc": 0,
        "cloudtrail": 0,
    }

    risk_scores = []
    aws_accounts = set()
    accounts_with_resources = set()
    accounts_with_findings = set()


    # ========================================================
    # PROCESS SCANS (sorted newest to oldest)
    # ========================================================

    for scan in scans:

        if not isinstance(scan, dict):
            continue


        # ----------------------------------------------------
        # RISK SCORE & TREND (historical timeline)
        # ----------------------------------------------------

        try:
            score = float(scan.get("risk_score", 0) or 0)
        except (ValueError, TypeError):
            score = 0

        risk_scores.append(score)

        risk_trend.append(
            {
                "risk_score": score,
                "scan_time": str(
                    scan.get("scan_time")
                    or scan.get("timestamp")
                    or "Unknown"
                ),
            }
        )


        # ----------------------------------------------------
        # SECURITY LEVEL
        # ----------------------------------------------------

        security_level = str(
            scan.get("security_level", "") or ""
        ).strip().lower()

        if security_level == "critical":
            critical_scans += 1


        # ----------------------------------------------------
        # ACCOUNT IDENTITY
        # ----------------------------------------------------

        account_id = scan.get("account_id")
        aws_account_id = scan.get("aws_account_id")
        account = scan.get("account")
        account_name = scan.get("account_name")

        if aws_account_id and str(aws_account_id).strip():
            account_key = f"aws:{str(aws_account_id).strip()}"
        elif account_id:
            account_key = f"internal:{account_id}"
        elif account:
            account_key = f"name:{account}"
        elif account_name:
            account_key = f"name:{account_name}"
        else:
            account_key = "default"

        aws_accounts.add(account_key)


        # ----------------------------------------------------
        # RESOURCES: Latest scan per unique account only
        # Prevents historical duplication/accumulation
        # ----------------------------------------------------

        if account_key not in accounts_with_resources:
            accounts_with_resources.add(account_key)

            scan_resources = scan.get("resources", {})
            if isinstance(scan_resources, dict):
                for res_key in ("ec2", "s3", "iam", "rds", "vpc", "cloudtrail"):
                    try:
                        resources[res_key] += int(
                            scan_resources.get(res_key, 0) or 0
                        )
                    except (ValueError, TypeError):
                        pass


        # ----------------------------------------------------
        # FINDINGS / SEVERITY: Latest scan per unique account
        # Prevents historical finding accumulation
        # ----------------------------------------------------

        if account_key not in accounts_with_findings:
            accounts_with_findings.add(account_key)

            findings = scan.get("findings", [])
            if isinstance(findings, list):
                for finding in findings:
                    if not isinstance(finding, dict):
                        continue

                    severity_value = str(
                        finding.get("severity", "INFO") or "INFO"
                    ).strip().upper()

                    if severity_value in severity:
                        severity[severity_value] += 1


    # ========================================================
    # CALCULATE RISK STATISTICS
    # ========================================================

    if risk_scores:
        highest_risk = max(risk_scores)
        lowest_risk = min(risk_scores)
        average_risk = round(sum(risk_scores) / len(risk_scores), 2)


    # ========================================================
    # TOTAL RESOURCES
    # ========================================================

    total_resources = sum(resources.values())


    # ========================================================
    # LATEST SCAN & SECURITY LEVEL
    # ========================================================

    latest_risk_score = 0
    latest_security_level = "Unknown"
    latest_scan_info = None

    if scans:
        first_scan = scans[0]

        try:
            latest_risk_score = float(
                first_scan.get("risk_score", 0) or 0
            )
        except (ValueError, TypeError):
            latest_risk_score = 0

        latest_security_level = str(
            first_scan.get("security_level", "Unknown") or "Unknown"
        )

        latest_scan_info = {
            "id": str(first_scan.get("_id", "")),
            "account": first_scan.get(
                "account",
                first_scan.get(
                    "aws_account_id",
                    first_scan.get("account_name", "AWS Account"),
                ),
            ),
            "status": str(first_scan.get("status", "completed")),
            "coverage": str(first_scan.get("coverage", "COMPLETE")),
            "service_coverage": first_scan.get("service_coverage"),
            "failed_regions": first_scan.get("failed_regions", []),
            "regional_failures": first_scan.get("regional_failures", {}),
            "regions_searched": first_scan.get("regions_searched", []),
            "scan_time": str(
                first_scan.get("scan_time")
                or first_scan.get("timestamp")
                or "Unknown"
            ),
            "risk_score": latest_risk_score,
            "security_level": latest_security_level,
        }


    # ========================================================
    # SECURITY LEVEL
    # ========================================================

    if latest_security_level and latest_security_level != "Unknown":
        security_level = latest_security_level
    elif average_risk <= 20:
        security_level = "Excellent"
    elif average_risk <= 40:
        security_level = "Good"
    elif average_risk <= 60:
        security_level = "Medium"
    elif average_risk <= 80:
        security_level = "High"
    else:
        security_level = "Critical"


    # ========================================================
    # COMPLIANCE SCORE
    # ========================================================

    compliance_score = max(
        0,
        round(100 - average_risk, 2)
    )


    # ========================================================
    # CRITICAL FINDINGS (Combined CRITICAL + HIGH)
    # ========================================================

    critical_findings = severity.get("CRITICAL", 0) + severity.get("HIGH", 0)


    # ========================================================
    # RECENT SCANS
    # ========================================================

    for scan in scans[:5]:
        if not isinstance(scan, dict):
            continue

        recent_scans.append(
            {
                "id": str(scan.get("_id", "")),
                "account": scan.get(
                    "account",
                    scan.get(
                        "aws_account_id",
                        scan.get("account_name", "AWS Account"),
                    ),
                ),
                "risk_score": scan.get("risk_score", 0),
                "security_level": scan.get("security_level", "Unknown"),
                "scan_time": str(
                    scan.get("scan_time")
                    or scan.get("timestamp")
                    or "Unknown"
                ),
                "coverage": scan.get("coverage", "COMPLETE"),
            }
        )


    # ========================================================
    # FINAL RESPONSE
    # ========================================================

    return {
        # Basic dashboard statistics
        "total_scans": len(scans),
        "latest_risk_score": latest_risk_score,
        "average_risk_score": average_risk,
        "security_level": security_level,
        "aws_accounts": len(aws_accounts),

        # Resource & Finding statistics
        "total_resources": total_resources,
        "total_findings": sum(severity.values()),
        "critical_findings": critical_findings,
        "compliance_score": compliance_score,

        # Risk statistics
        "highest_risk": highest_risk,
        "lowest_risk": lowest_risk,
        "average_risk": average_risk,
        "critical_scans": critical_scans,

        # Charts
        "risk_trend": risk_trend,
        "severity_distribution": severity,
        "resource_distribution": resources,

        # Recent scans and latest scan metadata
        "recent_scans": recent_scans,
        "latest_scan": latest_scan_info,
    }