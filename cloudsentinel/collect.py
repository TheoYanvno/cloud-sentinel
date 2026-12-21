"""Reads the account's settings with read-only AWS calls and saves them as an inventory (a JSON file). The rules
run on the inventory, never on the account itself, so checks can be repeated, tested and shared without access.

Needs boto3 (pip install boto3) and credentials for a dedicated test account with read-only permissions: the
AWS-managed SecurityAudit policy, or the smaller policy printed by `python -m cloudsentinel policy`.
Nothing here can change anything in the account: every call is a List, Get or Describe.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

READ_ONLY_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "CloudSentinelReadOnly", "Effect": "Allow", "Resource": "*", "Action": [
        "s3:ListAllMyBuckets", "s3:GetBucketPublicAccessBlock", "s3:GetBucketPolicyStatus", "s3:GetBucketAcl", "s3:GetEncryptionConfiguration",
        "s3:GetBucketVersioning", "s3:GetBucketLocation", "ec2:DescribeSecurityGroups", "ec2:DescribeVolumes", "ec2:DescribeRegions",
        "rds:DescribeDBInstances", "iam:GetAccountSummary", "iam:GetAccountPasswordPolicy", "iam:ListUsers", "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed", "iam:ListMFADevices", "iam:ListPolicies", "iam:GetPolicyVersion", "iam:ListEntitiesForPolicy",
        "cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus", "sts:GetCallerIdentity"]}],
}


def _iso(value) -> str | None:
    return value.astimezone(timezone.utc).isoformat() if isinstance(value, datetime) else value


def collect(session, regions: list[str] | None = None) -> dict:
    """The inventory of one account. `session` is a boto3.Session."""
    from botocore.exceptions import ClientError  # only needed with boto3

    def safe(fn, default=None, codes=()):
        try:
            return fn()
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") in codes:
                return default
            raise

    ident = session.client("sts").get_caller_identity()
    regions = regions or [session.region_name or "us-east-1"]
    s3 = session.client("s3")
    buckets = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        pab = safe(lambda: s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"], {}, ("NoSuchPublicAccessBlockConfiguration",))
        status = safe(lambda: s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"], False, ("NoSuchBucketPolicy",))
        acl = safe(lambda: s3.get_bucket_acl(Bucket=name)["Grants"], [])
        enc = safe(lambda: s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"], [], ("ServerSideEncryptionConfigurationNotFoundError",))
        ver = safe(lambda: s3.get_bucket_versioning(Bucket=name).get("Status", "Off"), "Off")
        public_acl = any(g.get("Grantee", {}).get("URI", "").endswith(("/AllUsers", "/AuthenticatedUsers")) for g in acl)
        buckets.append({"name": name, "publicAccessBlock": pab, "policyIsPublic": bool(status), "aclIsPublic": public_acl,
                        "encrypted": bool(enc), "versioning": ver})
    groups, volumes, databases = [], [], []
    for region in regions:
        ec2 = session.client("ec2", region_name=region)
        for page in ec2.get_paginator("describe_security_groups").paginate():
            for g in page["SecurityGroups"]:
                rules = []
                for p in g.get("IpPermissions", []):
                    cidrs = [r["CidrIp"] for r in p.get("IpRanges", [])] + [r["CidrIpv6"] for r in p.get("Ipv6Ranges", [])]
                    rules.append({"protocol": p.get("IpProtocol"), "from": p.get("FromPort"), "to": p.get("ToPort"), "cidrs": cidrs})
                groups.append({"id": g["GroupId"], "name": g.get("GroupName", ""), "region": region, "vpc": g.get("VpcId", ""), "inbound": rules})
        for page in ec2.get_paginator("describe_volumes").paginate():
            volumes.extend({"id": v["VolumeId"], "region": region, "encrypted": v.get("Encrypted", False), "state": v.get("State")} for v in page["Volumes"])
        rds = session.client("rds", region_name=region)
        for page in rds.get_paginator("describe_db_instances").paginate():
            databases.extend({"id": d["DBInstanceIdentifier"], "region": region, "encrypted": d.get("StorageEncrypted", False),
                              "public": d.get("PubliclyAccessible", False), "engine": d.get("Engine")} for d in page["DBInstances"])
    iam = session.client("iam")
    summary = iam.get_account_summary()["SummaryMap"]
    password_policy = safe(lambda: iam.get_account_password_policy()["PasswordPolicy"], None, ("NoSuchEntity",))
    users = []
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            keys = []
            for k in iam.list_access_keys(UserName=u["UserName"])["AccessKeyMetadata"]:
                last = iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"])["AccessKeyLastUsed"].get("LastUsedDate")
                keys.append({"id": k["AccessKeyId"][-4:], "status": k["Status"], "created": _iso(k["CreateDate"]), "lastUsed": _iso(last)})
            mfa = bool(iam.list_mfa_devices(UserName=u["UserName"])["MFADevices"])
            users.append({"name": u["UserName"], "created": _iso(u["CreateDate"]), "passwordLastUsed": _iso(u.get("PasswordLastUsed")), "mfa": mfa, "keys": keys})
    policies = []
    for page in iam.get_paginator("list_policies").paginate(Scope="Local", OnlyAttached=True):
        for p in page["Policies"]:
            doc = iam.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])["PolicyVersion"]["Document"]
            policies.append({"name": p["PolicyName"], "arn": p["Arn"], "document": doc})
    trails = session.client("cloudtrail").describe_trails().get("trailList", [])
    return {"account": ident["Account"][-4:].rjust(12, "*"), "collected": datetime.now(timezone.utc).isoformat(), "regions": regions,
            "s3": buckets, "securityGroups": groups, "volumes": volumes, "databases": databases,
            "iam": {"rootMfa": bool(summary.get("AccountMFAEnabled")), "rootAccessKeys": bool(summary.get("AccountAccessKeysPresent")),
                    "passwordPolicy": password_policy, "users": users, "policies": policies},
            "cloudtrail": [{"name": t["Name"], "multiRegion": t.get("IsMultiRegionTrail", False), "logValidation": t.get("LogFileValidationEnabled", False)} for t in trails]}


def collect_to_file(path: str, profile: str | None, regions: list[str] | None) -> dict:
    try:
        import boto3
    except ImportError as e:
        raise SystemExit("Collecting needs boto3: pip install boto3. (Scanning a saved inventory doesn't.)") from e
    inv = collect(boto3.Session(profile_name=profile), regions)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(inv, f, indent=1, default=str)
    return inv
