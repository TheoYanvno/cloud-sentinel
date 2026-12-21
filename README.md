# ☁️ CloudSentinel

A cloud security posture scanner: read-only checks of a test AWS account for public storage, open security groups, missing encryption, risky IAM settings and missing audit logs, with the evidence and the fix for each finding, and a history of when each one was found and resolved.

## What it does

- **Read-only by design.** The collector makes only List, Get and Describe calls, with credentials for a dedicated test account. `python -m cloudsentinel policy` prints the least-privilege IAM policy to give it (or use AWS's SecurityAudit policy). Access key IDs are shortened to their last four characters and the account number is masked.
- **Collect once, check anywhere.** `collect` saves the account's settings as an inventory (JSON); the rules run on the inventory, so a scan can be repeated, tested and shared without access to the account.
- **A rule catalog** with severity, evidence and a fix for each finding:

| Rule | Checks | Severity |
|---|---|---|
| CS001–CS004 | S3: public buckets, no public access block, no default encryption, versioning off | critical to low |
| CS010–CS011 | Security groups open to the internet on risky ports (SSH, RDP, databases…) or on every port | high, critical |
| CS020–CS022 | Unencrypted EBS volumes and RDS databases; publicly reachable databases | medium, high |
| CS030–CS036 | Root without MFA or with access keys; users without MFA; access keys unused or older than 90 days; `"Action": "*"` on `"Resource": "*"`; no password policy | critical to low |
| CS040 | No multi-region CloudTrail trail | high |

- **Tracking.** Every scan is saved in a SQLite file: new findings open, ones seen again are updated, and ones that disappear are marked resolved, with first-seen, last-seen and resolved dates. Export everything as CSV or JSON.
- **A React dashboard** (`python -m cloudsentinel serve`, on this computer only): open findings by severity, filter by service, each finding's evidence, why it matters and how to fix it, what's been resolved, and every scan.

## Run it (Windows, macOS or Linux)

Python 3.10 or newer. Scanning and the dashboard need nothing else; collecting from AWS needs `pip install boto3`.

```
python -m cloudsentinel demo                      # scan the sample account into demo.db
python -m cloudsentinel serve --db demo.db        # http://127.0.0.1:8765

python -m cloudsentinel policy                    # the read-only policy for the scanner's IAM user or role
python -m cloudsentinel collect --profile cloudsentinel-test --region us-east-1 --out inventory.json
python -m cloudsentinel scan inventory.json --fail-on high
python -m cloudsentinel export --format csv > findings.csv
```

Tests: `python -m unittest discover tests`. To rebuild the dashboard: `npm install` then `npm run build`.

## What's next

- More services (KMS key rotation, Lambda, EKS) and more regions at once
- Azure and Google Cloud collectors feeding the same rules
- Suppressions with a reason and an expiry date

## Built with

Python, boto3 and AWS APIs (read-only), SQLite, React and esbuild. The plan's FastAPI, PostgreSQL and Docker were set aside to keep it small and dependency-free; the standard library's web server serves the dashboard locally.

## Responsible use

Built for learning and defense. Run it only against cloud accounts you own or are authorized to assess, ideally a dedicated test account.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
