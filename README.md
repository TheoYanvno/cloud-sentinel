# ☁️ CloudSentinel

A cloud security posture scanner: read-only checks of a test AWS account for public storage, open security groups, missing encryption and risky IAM policies.

**Status:** in planning. Code is on the way.

## Planned features

- Connect to a dedicated test account with read-only, least-privilege credentials
- Checks for public storage, open security groups, unencrypted storage, risky IAM policies and unused credentials
- A rule catalog with severity, evidence and how to fix each finding
- Export findings and track when they're resolved

## Built with

Python, Boto3 and AWS APIs, FastAPI, PostgreSQL, Docker

## Responsible use

Built for learning and defense. Run it only on systems, networks and accounts you own or are authorized to test.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
