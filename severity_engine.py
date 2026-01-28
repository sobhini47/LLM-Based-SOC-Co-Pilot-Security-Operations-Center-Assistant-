import requests
import json
import re
import pandas as pd
from tqdm import tqdm

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "mistral:7b-instruct"

SEVERITY_MAP = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "VERY HIGH": 4,
    "DANGEROUS": 5
}

def call_ollama(log_line):
    prompt = f"""
You are a SOC analyst AI.

Analyze the following web server log and classify ONLY the severity.

Severity labels:
INFO, LOW, MEDIUM, HIGH, VERY HIGH, DANGEROUS

Rules:
- Normal GET/200 traffic → INFO
- Repeated requests, bots → LOW or MEDIUM
- Suspicious scanning, error logs → HIGH
- Attack patterns → VERY HIGH
- Active exploitation → DANGEROUS

Return JSON ONLY:
{{"severity":"<LABEL>"}}

Log:
{log_line}
"""

    payload = {
        "model": MODEL,
        "prompt": prompt,
        "stream": False
    }

    response = requests.post(OLLAMA_URL, json=payload, timeout=60)
    text = response.json()["response"]

    match = re.search(r'\{.*\}', text, re.DOTALL)
    if match:
        result = json.loads(match.group())
        sev = result.get("severity", "INFO").upper()
        return sev, SEVERITY_MAP.get(sev, 0)

    return "INFO", 0


def process_logs(input_file):
    enriched = []
    severity_only = []

    with open(input_file, "r", encoding="utf-8") as f:
        logs = f.readlines()

    for log in tqdm(logs, desc="Analyzing Logs"):
        sev, sev_num = call_ollama(log.strip())

        enriched.append({
            "log": log.strip(),
            "severity": sev,
            "severity_number": sev_num
        })

        severity_only.append({
            "severity": sev,
            "severity_number": sev_num
        })

    df_full = pd.DataFrame(enriched)
    df_sev = pd.DataFrame(severity_only)

    df_full.to_csv("output/enriched_logs.csv", index=False)
    df_sev.to_csv("output/severity_only.csv", index=False)

    print("✅ Processing complete")


if __name__ == "__main__":
    process_logs("data/access.log")
