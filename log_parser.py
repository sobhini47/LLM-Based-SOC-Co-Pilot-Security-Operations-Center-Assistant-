# log_parser.py
import re
from datetime import datetime

# ---------------- Platform extraction ----------------
# log_parser.py
import re
from datetime import datetime

# ---------------- Platform extraction ----------------
# ---------------- Platform extraction ----------------
def extract_platform_from_log(log: str) -> str:
    """
    Extract detailed platform info from raw log entry.
    Example: Mozilla Firefox, Google Chrome, DotBot, Curl, etc.
    """
    try:
        # Look for user-agent in quotes at the end of log
        ua_match = re.search(r'"([^"]+)"$', log)
        if ua_match:
            user_agent = ua_match.group(1)
            ua_lower = user_agent.lower()

            # -------- Browsers --------
            if "firefox" in ua_lower or "mozilla" in ua_lower:
                return "Mozilla Firefox"
            elif "edg" in ua_lower or "edge" in ua_lower:
                return "Microsoft Edge"
            elif "chrome" in ua_lower and "chromium" not in ua_lower:
                return "Google Chrome"
            elif "safari" in ua_lower and "chrome" not in ua_lower:
                return "Apple Safari"

            # -------- Bots / Crawlers --------
            elif "dotbot" in ua_lower:
                return "DotBot Crawler"
            elif "bot" in ua_lower or "crawler" in ua_lower or "spider" in ua_lower:
                return "Web Crawler"

            # -------- Scripts / Tools --------
            elif "curl" in ua_lower:
                return "Curl Script"
            elif "wget" in ua_lower:
                return "Wget Script"

            # -------- Fallback --------
            else:
                return "Other User Agent"

    except Exception:
        pass

    return "Unknown"



# ---------------- Timestamp extraction ----------------
def extract_timestamp_from_log(log: str) -> datetime:
    """
    Extract timestamp from log entry.
    Example log: [13/Oct/2025:00:54:03 -0700]
    """
    try:
        ts_match = re.search(r"\[(.*?)\]", log)
        if ts_match:
            ts_str = ts_match.group(1)
            return datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
    except Exception:
        pass
    # fallback
    return datetime.now()
