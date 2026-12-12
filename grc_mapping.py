"""GRC mapping registry for HK-AIMS.

The internal label keys keep the group's original ``A.8_...`` names so that
existing training data do not need to be relabelled.  The ISO/IEC 27001 and
HKMA C-RAF references below are the corrected display mappings.
"""

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class BankingGRCControl:
    mapping_id: str
    display_name: str
    iso_27001_clause: str
    craf_control: str
    audit_severity: str
    remediation_sla_days: int
    standard_audit_action: str
    recommended_steps: List[str]


BANKING_GRC_REGISTRY: Dict[str, BankingGRCControl] = {
    "A.8_THIRD_PARTY_RISK": BankingGRCControl(
        mapping_id="A.8_THIRD_PARTY_RISK",
        display_name="Third-party risk",
        iso_27001_clause=(
            "ISO/IEC 27001:2022 Annex A.5.21 "
            "(Managing information security in the ICT supply chain)"
        ),
        craf_control="HKMA C-RAF 2.0 Domain 7 (Third-Party Risk Management)",
        audit_severity="Critical",
        remediation_sla_days=14,
        standard_audit_action=(
            "Confirm whether the affected supplier or service is used, request "
            "the supplier's remediation evidence, and record the exposure in "
            "the third-party risk register."
        ),
        recommended_steps=[
            "Confirm the affected supplier, product and version with the service owner.",
            "Request the supplier's patch or mitigation evidence and target date.",
            "Consider temporary access restrictions if exposure is confirmed.",
            "Record the decision and evidence for third-party risk review.",
        ],
    ),
    "A.8_VULNERABILITY_MGMT": BankingGRCControl(
        mapping_id="A.8_VULNERABILITY_MGMT",
        display_name="Vulnerability management",
        iso_27001_clause=(
            "ISO/IEC 27001:2022 Annex A.8.8 "
            "(Management of technical vulnerabilities)"
        ),
        craf_control="HKMA C-RAF 2.0 Domain 3 (Protection)",
        audit_severity="High",
        remediation_sla_days=7,
        standard_audit_action=(
            "Confirm exposure on matched assets and prioritise patching or "
            "mitigation through the normal change process."
        ),
        recommended_steps=[
            "Confirm the installed product and version on each matched asset.",
            "Check vendor guidance and whether exploitation is known.",
            "Apply the patch or compensating control through change management.",
            "Rescan or otherwise verify that the vulnerability is remediated.",
        ],
    ),
    "A.8_DATA_PROTECTION": BankingGRCControl(
        mapping_id="A.8_DATA_PROTECTION",
        display_name="Data leakage / data protection",
        iso_27001_clause=(
            "ISO/IEC 27001:2022 Annex A.8.12 "
            "(Data leakage prevention)"
        ),
        craf_control="HKMA C-RAF 2.0 Domain 3 (Protection)",
        audit_severity="Critical",
        remediation_sla_days=3,
        standard_audit_action=(
            "Confirm whether customer or confidential data could be exposed, "
            "contain the issue, and escalate to security and privacy teams."
        ),
        recommended_steps=[
            "Confirm the data types and records potentially affected.",
            "Apply containment or access restrictions if exposure is confirmed.",
            "Review relevant access and database logs for unauthorised activity.",
            "Escalate to security, privacy and compliance teams for notification assessment.",
        ],
    ),
    "A.8_LOGGING_MONITORING": BankingGRCControl(
        mapping_id="A.8_LOGGING_MONITORING",
        display_name="Logging and monitoring",
        iso_27001_clause=(
            "ISO/IEC 27001:2022 Annex A.8.15 (Logging) and "
            "A.8.16 (Monitoring activities)"
        ),
        craf_control="HKMA C-RAF 2.0 Domain 4 (Detection)",
        audit_severity="Medium",
        remediation_sla_days=30,
        standard_audit_action=(
            "Confirm whether logging or detection coverage is affected and "
            "restore centralised monitoring and alerting."
        ),
        recommended_steps=[
            "Confirm which logs, sensors or alerts are affected.",
            "Restore centralised log collection and time synchronisation.",
            "Test the relevant SIEM correlation and alert rules.",
            "Record any monitoring gap and compensating checks.",
        ],
    ),
}

# Accept the cleaner labels used in the revised report as aliases.
LABEL_ALIASES = {
    "THIRD_PARTY_RISK": "A.8_THIRD_PARTY_RISK",
    "VULNERABILITY_MGMT": "A.8_VULNERABILITY_MGMT",
    "VULNERABILITY_MANAGEMENT": "A.8_VULNERABILITY_MGMT",
    "DATA_LEAKAGE": "A.8_DATA_PROTECTION",
    "DATA_PROTECTION": "A.8_DATA_PROTECTION",
    "LOGGING_MONITORING": "A.8_LOGGING_MONITORING",
}

# Candidate descriptions used only by the pretrained zero-shot fallback.
ZERO_SHOT_LABELS = {
    "third-party supplier or outsourced service risk": "A.8_THIRD_PARTY_RISK",
    "technical vulnerability requiring patching": "A.8_VULNERABILITY_MGMT",
    "data leakage or unauthorised disclosure of confidential data": "A.8_DATA_PROTECTION",
    "logging, monitoring or security detection failure": "A.8_LOGGING_MONITORING",
}


def normalise_label(label: str) -> str:
    """Return a registry key for a model label, or an empty string."""
    key = str(label).strip().upper().replace("-", "_").replace(" ", "_")
    if key in BANKING_GRC_REGISTRY:
        return key
    return LABEL_ALIASES.get(key, "")
