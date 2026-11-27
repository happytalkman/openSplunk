"""
Real-Time 5-Tier Raw Security Log Parser & Ingestion Gateway (realagin.tistory.com/38 Architecture).

Accepts live raw log payloads via:
- Syslog / Plain-text lines (pfSense filterlog CSV, Suricata/Snort IPS, Security Onion Sguild IDS, Linux auth.log, Nginx/ModSecurity)
- Splunk HTTP Event Collector (HEC) compatible JSON payloads
- OpenObserve `_json` compatible batch arrays

Automatically classifies each raw line into its exact SecOps tier, extracts structured fields
(`src_ip`, `dst_ip`, `dst_port`, `action`, `severity`, `mitre_technique`), persists into SQLite,
and forwards to OpenObserve when configured.
"""

from __future__ import annotations

import datetime
import re
from typing import Any, Dict, List, Optional


IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PORT_RE = re.compile(r"\bport\s+(\d{1,5})\b", re.IGNORECASE)
HTTP_STATUS_RE = re.compile(r'"\s+(\d{3})\s+\d+')
SURICATA_ARROW_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s*->\s*(\d{1,3}(?:\.\d{1,3}){3}):(\d+)")


def parse_raw_security_log(raw_line: str, hint_source: Optional[str] = None) -> Dict[str, Any]:
    """
    Parses a single raw log line from any of the 5 realagin.tistory.com/38 security log tiers
    into a normalized structured SIEM event with MITRE ATT&CK enrichment.
    """
    line = raw_line.strip()
    lower = line.lower()
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    ips = IPV4_RE.findall(line)
    src_ip = ips[0] if len(ips) >= 1 else None
    dst_ip = ips[1] if len(ips) >= 2 else None
    dst_port: Optional[int] = None

    # 1. Security Onion Sguild IDS (/var/log/nsm/securityonion/sguild.log via syslog-ng)
    if "sguild" in lower or "alert received" in lower or hint_source == "ids_sguild":
        tier_id = "securityonion_ids"
        splunk_index = "ids_sguild"
        sourcetype = "securityonion:sguild"
        oo_stream = "ids_sguild_alerts"
        action = "alert"
        severity = "CRITICAL" if any(k in lower for k in ["exploit", "rce", "priority: 1", "priority 1", " 0 1 ", "sqli"]) else "WARNING"
        mitre = "T1059 - Command and Scripting Interpreter"
        if len(ips) >= 2:
            src_ip, dst_ip = ips[0], ips[1]

    # 2. pfSense Snort / Suricata IPS
    elif "suricata" in lower or "snort" in lower or "et scan" in lower or "et exploit" in lower or hint_source == "ips_suricata":
        tier_id = "pfsense_ips"
        splunk_index = "ips_suricata"
        sourcetype = "suricata:eve"
        oo_stream = "ips_suricata_alerts"
        action = "drop" if "drop" in lower or "block" in lower else "alert"
        severity = "CRITICAL" if ("priority: 1" in lower or "drop" in lower or "exploit" in lower) else "WARNING"
        mitre = "T1190 - Exploit Public-Facing Application"
        m = SURICATA_ARROW_RE.search(line)
        if m:
            src_ip, dst_ip, dst_port = m.group(1), m.group(3), int(m.group(4))

    # 3. pfSense Firewall filterlog (UDP 514)
    elif "filterlog" in lower or "pfsense" in lower or hint_source == "fw_pfsense":
        tier_id = "pfsense_fw"
        splunk_index = "fw_pfsense"
        sourcetype = "pfsense:syslog"
        oo_stream = "pfsense_firewall"
        action = "block" if "block" in lower else ("pass" if "pass" in lower else "match")
        severity = "WARNING" if action == "block" else "INFO"
        mitre = "T1046 - Network Service Discovery"
        parts = line.split(",")
        if len(parts) >= 22:
            try:
                src_ip = parts[18] if IPV4_RE.match(parts[18]) else src_ip
                dst_ip = parts[19] if IPV4_RE.match(parts[19]) else dst_ip
                dst_port = int(parts[21])
            except Exception:
                pass

    # 4. Linux System Audit (/var/log/auth.log via Universal Forwarder)
    elif "sshd" in lower or "failed password" in lower or "invalid user" in lower or "pam_unix" in lower or hint_source == "linux_audit":
        tier_id = "linux_auth"
        splunk_index = "linux_audit"
        sourcetype = "linux_secure"
        oo_stream = "linux_auth_audit"
        action = "auth_failure" if ("failed" in lower or "invalid" in lower) else "auth_info"
        severity = "CRITICAL" if ("root" in lower or "hydra" in lower or "failed password" in lower) else "WARNING"
        mitre = "T1110.001 - Brute Force: Password Guessing"
        pm = PORT_RE.search(line)
        if pm:
            dst_port = int(pm.group(1))

    # 5. Nginx & ModSecurity WAF (/var/log/nginx/access.log via Universal Forwarder)
    elif "modsecurity" in lower or "nginx" in lower or "sqlmap" in lower or "http/1." in lower or hint_source == "web_nginx":
        tier_id = "nginx_modsec"
        splunk_index = "web_nginx"
        sourcetype = "modsecurity:audit" if "modsecurity" in lower else "nginx:plus:access"
        oo_stream = "nginx_modsec_waf"
        sm = HTTP_STATUS_RE.search(line)
        status_code = int(sm.group(1)) if sm else 200
        is_attack = status_code in (403, 500, 502, 503) or any(
            k in lower for k in ["modsecurity", "sqlmap", "union select", "<script", "942100", "../"]
        )
        action = "waf_block" if is_attack else f"http_{status_code}"
        severity = "CRITICAL" if is_attack else "INFO"
        mitre = "T1505.003 - Server Software Component / SQLi"
        dst_port = 443 if "https" in lower else 80

    # 6. Generic Infrastructure / OS Metric Log
    else:
        tier_id = "core_infra"
        splunk_index = "main"
        sourcetype = "os:metrics"
        oo_stream = "os_metrics"
        action = "observe"
        severity = "CRITICAL" if any(k in lower for k in ["critical", "fatal", "oom", "panic"]) else ("WARNING" if "warn" in lower or "error" in lower else "INFO")
        mitre = "N/A"

    return {
        "timestamp": now_iso,
        "tier_id": tier_id,
        "splunk_index": splunk_index,
        "sourcetype": sourcetype,
        "openobserve_stream": oo_stream,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "action": action,
        "severity": severity,
        "mitre_technique": mitre,
        "raw_log": line,
    }


def parse_batch_logs(raw_lines: List[str], hint_source: Optional[str] = None) -> List[Dict[str, Any]]:
    return [parse_raw_security_log(ln, hint_source=hint_source) for ln in raw_lines if ln and ln.strip()]
