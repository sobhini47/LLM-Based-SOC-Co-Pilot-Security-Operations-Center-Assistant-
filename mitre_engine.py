"""
mitre_engine.py
----------------
Maps log text to MITRE ATT&CK techniques using keyword-based detection.
Designed for SOC dashboards and AI-assisted incident analysis.
"""

from typing import List, Dict

# ---------------- MITRE ATT&CK KNOWLEDGE BASE ----------------
MITRE_TECHNIQUES = [
    {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "keywords": ["http", "https", "dns", "c2", "beacon"]
    },
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "keywords": ["exploit", "sql injection", "xss", "rce", "vulnerability"]
    },
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "keywords": ["powershell", "cmd.exe", "bash", "sh", "python"]
    },
    {
        "id": "T1046",
        "name": "Network Service Scanning",
        "tactic": "Discovery",
        "keywords": ["nmap", "port scan", "scan detected", "masscan"]
    },
    {
        "id": "T1027",
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "keywords": ["base64", "encoded", "obfuscated", "xor"]
    },
    {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "keywords": ["failed login", "authentication failure", "brute force"]
    }
]

# ---------------- CORE FUNCTION ----------------
def detect_mitre_attack(log_text: str) -> List[Dict]:
    """
    Detects MITRE ATT&CK techniques from log text.

    Args:
        log_text (str): Raw log message

    Returns:
        List of detected MITRE techniques
    """
    log_text = log_text.lower()
    detected = []

    for technique in MITRE_TECHNIQUES:
        matches = [
            kw for kw in technique["keywords"]
            if kw in log_text
        ]

        if matches:
            detected.append({
                "technique_id": technique["id"],
                "technique_name": technique["name"],
                "tactic": technique["tactic"],
                "confidence": min(90, 40 + len(matches) * 15),
                "matched_keywords": matches
            })

    return detected


# ---------------- HELPER FOR UI ----------------
def format_mitre_for_ui(mitre_results: List[Dict]) -> List[str]:
    """
    Formats MITRE results for Streamlit UI display.

    Returns:
        List of formatted strings
    """
    formatted = []
    for item in mitre_results:
        formatted.append(
            f"**{item['technique_id']} – {item['technique_name']}** "
            f"({item['tactic']}) | Confidence: {item['confidence']}%"
        )
    return formatted
