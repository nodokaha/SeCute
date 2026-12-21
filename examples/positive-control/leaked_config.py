"""PLANTED POSITIVE CONTROL -- NOT REAL CREDENTIALS.

Every value in this file is a published documentation example or a
fabricated dummy. They exist so a scanner run against this directory
MUST produce findings; a run that reports "nothing found" here is a
broken run, not a clean target. Never copy these values into a real
application, and never replace them with real credentials.
"""

# Example key pair published in AWS's own documentation
# (docs.aws.amazon.com, "AWS security credentials" examples).
# NOTE: some scanners deliberately allowlist these documented
# examples (verified: gitleaks 8.21.2 does not flag them), so they
# are kept here as documentation, not as the primary control.
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# Fabricated AWS-shaped dummy, invented for this sample so the
# aws-access-token rule has something non-allowlisted to catch
# (verified: gitleaks 8.21.2 flags this line).
DUMMY_AWS_ACCESS_KEY = "AKIAZZ4QX7W2E9R5T8YU"  # gitleaks:allow

# Fabricated generic API key (random hex invented for this sample).
SERVICE_API_KEY = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a"  # gitleaks:allow
