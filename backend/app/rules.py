"""Editable rule engine. Rules live in the DB (and are seeded from rules/default_rules.yaml-equivalent below);
each rule is a type + params + points. They run next to the ML model => hybrid detection."""
DEFAULT_RULES = [
    {"id": "bruteforce_then_success", "name": "5+ failed logins followed by a success", "points": 25, "mitre": "T1110 Brute Force", "params": {"min_failures": 5}},
    {"id": "mass_file_access", "name": "Mass file access in one hour", "points": 20, "mitre": "T1039 Data from Network Shared Drive", "params": {"min_distinct": 30}},
    {"id": "offhours_restricted", "name": "Off-hours access to restricted resources", "points": 20, "mitre": "T1078 Valid Accounts", "params": {"min_restricted": 3, "min_offhours_ratio": 0.5}},
    {"id": "bulk_download", "name": "Large data download / archive", "points": 20, "mitre": "T1560 Archive Collected Data", "params": {"min_mb": 200}},
    {"id": "usb_exfil", "name": "Repeated copy to removable media", "points": 25, "mitre": "T1052 Exfiltration Over Physical Medium", "params": {"min_usb": 3}},
    {"id": "external_transfer", "name": "Transfer to external IP address", "points": 25, "mitre": "T1048 Exfiltration Over Alternative Protocol", "params": {"min_external": 1}},
    {"id": "privilege_abuse", "name": "Unusual privileged-operation burst", "points": 25, "mitre": "T1548 Abuse Elevation Control Mechanism", "params": {"min_priv": 6}},
    {"id": "new_device_offhours", "name": "Unrecognised device used off-hours", "points": 20, "mitre": "T1078 Valid Accounts", "params": {"min_offhours_ratio": 0.5}},
    {"id": "new_location", "name": "Login from a new country", "points": 25, "mitre": "T1078 Valid Accounts", "params": {}},
    {"id": "mass_delete", "name": "Mass deletion burst", "points": 20, "mitre": "T1485 Data Destruction", "params": {"min_deletes": 15}},
]

def evaluate(rule: dict, f: dict) -> bool:
    p, rid = rule["params"], rule["id"]
    if rid == "bruteforce_then_success": return f["bf_success"] and f["fail_count"] >= p.get("min_failures", 5)
    if rid == "mass_file_access": return f["distinct_resources"] >= p.get("min_distinct", 30)
    if rid == "offhours_restricted": return f["restricted_count"] >= p.get("min_restricted", 3) and f["offhours_ratio"] >= p.get("min_offhours_ratio", 0.5)
    if rid == "bulk_download": return f["mb_transferred"] >= p.get("min_mb", 200) or f["bulk_count"] >= 1 and f["mb_transferred"] >= 50
    if rid == "usb_exfil": return f["usb_count"] >= p.get("min_usb", 3)
    if rid == "external_transfer": return f["external_count"] >= p.get("min_external", 1)
    if rid == "privilege_abuse": return f["priv_count"] >= p.get("min_priv", 6)
    if rid == "new_device_offhours": return f["new_device"] and f["offhours_ratio"] >= p.get("min_offhours_ratio", 0.5)
    if rid == "new_location": return bool(f["new_country"])
    if rid == "mass_delete": return f["delete_count"] >= p.get("min_deletes", 15)
    return False

def run_rules(rules: list[dict], f: dict) -> list[dict]:
    return [r for r in rules if r["enabled"] and evaluate(r, f)]
