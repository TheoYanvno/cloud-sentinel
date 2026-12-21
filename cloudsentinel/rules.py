"""The rule catalog and the checks. Each check reads the inventory and returns findings with the resource, the
evidence that triggered it, and how to fix it."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone

SEVERITIES = ["low", "medium", "high", "critical"]
RISKY_PORTS = {22: "SSH", 3389: "Remote Desktop", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 23: "Telnet", 445: "SMB"}
STALE_DAYS = 90


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    service: str
    severity: str
    why: str
    fix: str


RULES = {r.id: r for r in [
    Rule("CS001", "Storage bucket is public", "S3", "critical", "Anyone on the internet can list or read what's in it.",
         "Turn on S3 Block Public Access for the bucket (and the account), and remove public grants from its policy and ACL."),
    Rule("CS002", "Bucket has no public access block", "S3", "medium", "Without it, one mistaken policy or ACL can make the bucket public.",
         "Turn on all four Block Public Access settings for the bucket."),
    Rule("CS003", "Bucket isn't encrypted by default", "S3", "medium", "Objects written without encryption are stored in plain form.",
         "Set default encryption (SSE-S3, or SSE-KMS for a key you control)."),
    Rule("CS004", "Bucket versioning is off", "S3", "low", "A deleted or overwritten object can't be recovered, including after ransomware.",
         "Turn on versioning, with a lifecycle rule to expire old versions."),
    Rule("CS010", "Security group open to the internet on a risky port", "EC2", "high", "Anyone can try to sign in to or attack this service from anywhere.",
         "Allow only the addresses that need it (your office IP, a VPN), or use Session Manager instead of open SSH or RDP."),
    Rule("CS011", "Security group open to the internet on every port", "EC2", "critical", "Every service on the instances behind it is reachable from anywhere.",
         "Remove the all-traffic rule and allow only the ports and addresses that are needed."),
    Rule("CS020", "Disk volume isn't encrypted", "EC2", "medium", "Snapshots and copies of the disk carry its data in plain form.",
         "Turn on EBS encryption by default; to fix this volume, copy a snapshot with encryption and replace it."),
    Rule("CS021", "Database isn't encrypted", "RDS", "high", "The database's storage, backups and snapshots aren't encrypted.",
         "Take a snapshot, copy it with encryption, and restore the database from the encrypted copy."),
    Rule("CS022", "Database is publicly reachable", "RDS", "high", "The database has a public address and can be reached from outside the network.",
         "Set Publicly accessible to No, and reach it from inside the VPC."),
    Rule("CS030", "Root account has no MFA", "IAM", "critical", "The root account can do anything, including close the account. A stolen password is enough.",
         "Turn on MFA for the root user (a hardware key or an authenticator app), and stop using root for everyday work."),
    Rule("CS031", "Root account has access keys", "IAM", "critical", "Root access keys can't be limited by any policy.",
         "Delete the root access keys; use IAM roles or users with least privilege instead."),
    Rule("CS032", "User can sign in without MFA", "IAM", "high", "A guessed or phished password is enough to get in.",
         "Require MFA for every user with a console password, or move people to IAM Identity Center."),
    Rule("CS033", "Access key unused for 90 days or more", "IAM", "medium", "Forgotten keys still work, and are often the ones that leak.",
         "Deactivate the key, then delete it if nothing breaks."),
    Rule("CS034", "Access key older than 90 days", "IAM", "low", "Long-lived keys have had more time to leak.",
         "Rotate the key: create a new one, update what uses it, then delete the old one. Better, use roles."),
    Rule("CS035", "Policy allows every action on every resource", "IAM", "high", "Anyone with this policy is effectively an administrator.",
         "Replace \"Action\": \"*\" with the specific actions and resources that are needed."),
    Rule("CS036", "No account password policy", "IAM", "medium", "Users can choose short or reused passwords.",
         "Set a password policy: at least 14 characters, and block reuse."),
    Rule("CS040", "No CloudTrail trail across all regions", "CloudTrail", "high", "Activity in the account isn't fully recorded, so an incident can't be investigated.",
         "Create a multi-region trail with log file validation, sending to a protected bucket."),
]}


@dataclass
class Finding:
    rule: str
    title: str
    service: str
    severity: str
    resource: str
    region: str
    evidence: str
    why: str
    fix: str

    def as_dict(self) -> dict:
        return asdict(self)


def _f(rule_id: str, resource: str, evidence: str, region: str = "global") -> Finding:
    r = RULES[rule_id]
    return Finding(r.id, r.title, r.service, r.severity, resource, region, evidence, r.why, r.fix)


def _days_since(stamp: str | None, now: datetime) -> int | None:
    if not stamp:
        return None
    t = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    return (now - (t if t.tzinfo else t.replace(tzinfo=timezone.utc))).days


def _open(cidrs: list[str]) -> bool:
    return any(c in ("0.0.0.0/0", "::/0") for c in cidrs)


def _statements(doc) -> list[dict]:
    s = (doc or {}).get("Statement", [])
    return s if isinstance(s, list) else [s]


def _as_list(v) -> list:
    return v if isinstance(v, list) else [v]


def check(inv: dict, now: datetime | None = None) -> list[Finding]:
    """Every finding in an inventory."""
    now = now or datetime.now(timezone.utc)
    out: list[Finding] = []
    for b in inv.get("s3", []):
        pab = b.get("publicAccessBlock") or {}
        blocked = all(pab.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
        if (b.get("policyIsPublic") or b.get("aclIsPublic")) and not blocked:
            out.append(_f("CS001", b["name"], "bucket policy is public" if b.get("policyIsPublic") else "ACL grants AllUsers or AuthenticatedUsers"))
        if not blocked:
            out.append(_f("CS002", b["name"], "missing: " + ", ".join(k for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets") if not pab.get(k))))
        if not b.get("encrypted"):
            out.append(_f("CS003", b["name"], "no default encryption rule"))
        if b.get("versioning") != "Enabled":
            out.append(_f("CS004", b["name"], f"versioning: {b.get('versioning') or 'Off'}"))
    for g in inv.get("securityGroups", []):
        label = f"{g['id']} ({g.get('name', '')})"
        for r in g.get("inbound", []):
            if not _open(r.get("cidrs", [])):
                continue
            if r.get("protocol") == "-1" or (r.get("from") in (0, None) and r.get("to") in (65535, None)):
                out.append(_f("CS011", label, "all traffic from 0.0.0.0/0", g.get("region", "")))
                continue
            for port, name in RISKY_PORTS.items():
                if r.get("from") is not None and r["from"] <= port <= r.get("to", r["from"]):
                    out.append(_f("CS010", label, f"port {port} ({name}) open to {', '.join(c for c in r['cidrs'] if c in ('0.0.0.0/0', '::/0'))}", g.get("region", "")))
    for v in inv.get("volumes", []):
        if not v.get("encrypted"):
            out.append(_f("CS020", v["id"], "Encrypted: false", v.get("region", "")))
    for d in inv.get("databases", []):
        if not d.get("encrypted"):
            out.append(_f("CS021", d["id"], f"{d.get('engine', '')} StorageEncrypted: false", d.get("region", "")))
        if d.get("public"):
            out.append(_f("CS022", d["id"], "PubliclyAccessible: true", d.get("region", "")))
    iam = inv.get("iam", {})
    if not iam.get("rootMfa"):
        out.append(_f("CS030", "root", "AccountMFAEnabled: 0"))
    if iam.get("rootAccessKeys"):
        out.append(_f("CS031", "root", "AccountAccessKeysPresent: 1"))
    if iam.get("passwordPolicy") is None:
        out.append(_f("CS036", "account", "no password policy set"))
    for u in iam.get("users", []):
        if u.get("passwordLastUsed") is not None and not u.get("mfa"):
            out.append(_f("CS032", f"user {u['name']}", "console password, no MFA device"))
        for k in u.get("keys", []):
            if k.get("status") != "Active":
                continue
            unused = _days_since(k.get("lastUsed") or k.get("created"), now)
            age = _days_since(k.get("created"), now)
            if unused is not None and unused >= STALE_DAYS:
                out.append(_f("CS033", f"user {u['name']} key …{k['id']}", f"last used {unused} days ago" if k.get("lastUsed") else f"never used, created {age} days ago"))
            elif age is not None and age >= STALE_DAYS:
                out.append(_f("CS034", f"user {u['name']} key …{k['id']}", f"created {age} days ago"))
    for p in iam.get("policies", []):
        for st in _statements(p.get("document")):
            if st.get("Effect") == "Allow" and "*" in _as_list(st.get("Action", [])) and "*" in _as_list(st.get("Resource", [])):
                out.append(_f("CS035", f"policy {p['name']}", '"Action": "*", "Resource": "*"'))
                break
    if not any(t.get("multiRegion") for t in inv.get("cloudtrail", [])):
        out.append(_f("CS040", "account", "no multi-region trail" if inv.get("cloudtrail") else "no trails"))
    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    return sorted(out, key=lambda f: (order[f.severity], f.rule, f.resource))
