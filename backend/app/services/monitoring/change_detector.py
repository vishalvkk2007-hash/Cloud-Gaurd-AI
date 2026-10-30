def detect_changes(old_scan, new_scan):
    """
    Detect changes between two consecutive scans.

    Semantics:
      - posture_score (or legacy risk_score): 0-100, higher indicates a healthier posture.
      - risk_points: 0-100, higher indicates greater risk.

    An improvement in posture indicates risk decreased, not increased.
    """
    changes = []

    if not old_scan:
        return [
            "First scan created"
        ]

    # 1. Compare risk points if explicitly available on both scans
    if (
        old_scan.get("risk_points") is not None
        and new_scan.get("risk_points") is not None
    ):
        try:
            old_rp = float(old_scan["risk_points"])
            new_rp = float(new_scan["risk_points"])

            if new_rp > old_rp:
                changes.append(f"Risk increased {old_rp} → {new_rp}")
            elif new_rp < old_rp:
                changes.append(f"Risk decreased {old_rp} → {new_rp}")
        except (ValueError, TypeError):
            pass
    else:
        # Fall back to posture score (or legacy risk_score which reflects posture)
        try:
            old_posture = float(
                old_scan.get(
                    "posture_score",
                    old_scan.get("risk_score", 0),
                )
                or 0
            )
            new_posture = float(
                new_scan.get(
                    "posture_score",
                    new_scan.get("risk_score", 0),
                )
                or 0
            )

            if new_posture < old_posture:
                changes.append(
                    f"Security posture decreased {old_posture} → {new_posture} (Risk increased)"
                )
            elif new_posture > old_posture:
                changes.append(
                    f"Security posture improved {old_posture} → {new_posture} (Risk decreased)"
                )
        except (ValueError, TypeError):
            pass

    # 2. Compare findings count
    old_findings = len(
        old_scan.get(
            "findings",
            []
        )
    )

    new_findings = len(
        new_scan.get(
            "findings",
            []
        )
    )

    if new_findings > old_findings:
        changes.append(
            "New security findings detected"
        )
    elif new_findings < old_findings:
        changes.append(
            "Security findings resolved"
        )

    return changes


def _finding_identity(finding: dict) -> str:
    """Extract a stable identity key for a finding across scans."""
    if not isinstance(finding, dict):
        return ""
    fid = finding.get("finding_id") or finding.get("id") or finding.get("_id")
    if fid:
        return str(fid).strip()
    service = str(finding.get("service") or finding.get("resource_type") or "").strip().lower()
    resource = str(finding.get("resource") or finding.get("resource_id") or "").strip().lower()
    issue = str(finding.get("issue") or finding.get("check_id") or finding.get("rule_id") or "").strip().lower()
    return f"{service}:{resource}:{issue}"


def detect_finding_diff(old_scan, new_scan):
    """
    Compare security findings between two consecutive scans.
    Identifies new findings, resolved findings, and changed/escalated findings.
    """
    if not old_scan:
        new_findings = list(new_scan.get("findings", []) or []) if isinstance(new_scan, dict) else []
        return {
            "new_findings": new_findings,
            "resolved_findings": [],
            "changed_findings": [],
            "summary": {
                "new_count": len(new_findings),
                "resolved_count": 0,
                "changed_count": 0,
            },
        }

    old_findings_list = list(old_scan.get("findings", []) or []) if isinstance(old_scan, dict) else []
    new_findings_list = list(new_scan.get("findings", []) or []) if isinstance(new_scan, dict) else []

    old_map = {}
    for f in old_findings_list:
        key = _finding_identity(f)
        if key:
            old_map[key] = f

    new_map = {}
    for f in new_findings_list:
        key = _finding_identity(f)
        if key:
            new_map[key] = f

    new_findings = []
    changed_findings = []
    resolved_findings = []

    for key, f_new in new_map.items():
        if key not in old_map:
            new_findings.append(f_new)
        else:
            f_old = old_map[key]
            old_sev = str(f_old.get("severity", "")).upper()
            new_sev = str(f_new.get("severity", "")).upper()
            old_status = str(f_old.get("status", "")).upper()
            new_status = str(f_new.get("status", "")).upper()
            if old_sev != new_sev or old_status != new_status:
                changed_findings.append({
                    "finding": f_new,
                    "previous_severity": old_sev,
                    "current_severity": new_sev,
                    "previous_status": old_status,
                    "current_status": new_status,
                })

    for key, f_old in old_map.items():
        if key not in new_map:
            resolved_findings.append(f_old)

    return {
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "changed_findings": changed_findings,
        "summary": {
            "new_count": len(new_findings),
            "resolved_count": len(resolved_findings),
            "changed_count": len(changed_findings),
        },
    }