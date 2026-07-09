"""
MITRE ATT&CK mapping for CICIDS2017 attack labels.
Maps traffic labels → Tactic → Technique → Technique ID
"""

from typing import Optional, Tuple

# Full mapping: CICIDS label → (tactic, technique, technique_id, severity)
CICIDS_MITRE_MAP = {
    # ── Benign ──────────────────────────────────────────────────────────────
    "BENIGN": None,

    # ── DoS / DDoS ──────────────────────────────────────────────────────────
    "DoS Hulk": (
        "Impact",
        "Network Denial of Service",
        "T1498",
        "high",
    ),
    "DoS GoldenEye": (
        "Impact",
        "Network Denial of Service",
        "T1498",
        "high",
    ),
    "DoS slowloris": (
        "Impact",
        "Endpoint Denial of Service",
        "T1499",
        "medium",
    ),
    "DoS Slowhttptest": (
        "Impact",
        "Endpoint Denial of Service",
        "T1499",
        "medium",
    ),
    "DDoS": (
        "Impact",
        "Network Denial of Service",
        "T1498",
        "critical",
    ),

    # ── Port Scan ────────────────────────────────────────────────────────────
    "PortScan": (
        "Discovery",
        "Network Service Discovery",
        "T1046",
        "medium",
    ),

    # ── Brute Force ──────────────────────────────────────────────────────────
    "FTP-Patator": (
        "Credential Access",
        "Brute Force",
        "T1110",
        "high",
    ),
    "SSH-Patator": (
        "Credential Access",
        "Brute Force",
        "T1110",
        "high",
    ),

    # ── Web Attacks ──────────────────────────────────────────────────────────
    "Web Attack – Brute Force": (
        "Credential Access",
        "Brute Force: Password Spraying",
        "T1110.003",
        "high",
    ),
    "Web Attack – XSS": (
        "Initial Access",
        "Exploit Public-Facing Application",
        "T1190",
        "high",
    ),
    "Web Attack – Sql Injection": (
        "Initial Access",
        "Exploit Public-Facing Application",
        "T1190",
        "critical",
    ),
    "Web Attack \u2013 Brute Force": (
        "Credential Access",
        "Brute Force: Password Spraying",
        "T1110.003",
        "high",
    ),
    "Web Attack \u2013 XSS": (
        "Initial Access",
        "Exploit Public-Facing Application",
        "T1190",
        "high",
    ),
    "Web Attack \u2013 Sql Injection": (
        "Initial Access",
        "Exploit Public-Facing Application",
        "T1190",
        "critical",
    ),

    # ── Infiltration ─────────────────────────────────────────────────────────
    "Infiltration": (
        "Command and Control",
        "Application Layer Protocol",
        "T1071",
        "critical",
    ),

    # ── Botnet ───────────────────────────────────────────────────────────────
    "Bot": (
        "Command and Control",
        "Application Layer Protocol",
        "T1071",
        "critical",
    ),

    # ── Heartbleed ────────────────────────────────────────────────────────────
    "Heartbleed": (
        "Credential Access",
        "Exploitation for Credential Access",
        "T1212",
        "critical",
    ),
}

# Severity score weights
SEVERITY_SCORES = {
    "critical": 100,
    "high": 70,
    "medium": 40,
    "low": 10,
    None: 0,
}


def map_label_to_mitre(label: str) -> dict:
    """Return MITRE mapping dict for a given CICIDS label."""
    # Normalize label
    label_clean = label.strip()

    mapping = CICIDS_MITRE_MAP.get(label_clean)

    if mapping is None:
        # Check if benign
        if label_clean.upper() == "BENIGN":
            return {
                "mitre_tactic": None,
                "mitre_technique": None,
                "mitre_technique_id": None,
                "severity": "low",
            }
        # Unknown label — treat as suspicious
        return {
            "mitre_tactic": "Unknown",
            "mitre_technique": "Unknown",
            "mitre_technique_id": None,
            "severity": "medium",
        }

    tactic, technique, technique_id, severity = mapping
    return {
        "mitre_tactic": tactic,
        "mitre_technique": technique,
        "mitre_technique_id": technique_id,
        "severity": severity,
    }


def get_severity_score(severity: str) -> int:
    return SEVERITY_SCORES.get(severity, 0)


def is_attack(label: str) -> bool:
    label_clean = label.strip().upper()
    return label_clean != "BENIGN"


def get_all_techniques() -> list:
    """Return unique MITRE techniques for the heatmap."""
    seen = set()
    result = []
    for label, mapping in CICIDS_MITRE_MAP.items():
        if mapping:
            tactic, technique, technique_id, severity = mapping
            key = technique_id
            if key and key not in seen:
                seen.add(key)
                result.append({
                    "technique_id": technique_id,
                    "technique": technique,
                    "tactic": tactic,
                })
    return result
