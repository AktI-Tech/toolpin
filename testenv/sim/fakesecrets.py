"""Fake, well-known-example secrets, assembled at runtime so no token-shaped literal sits in
the repository (keeps secret scanners quiet). None of these are real credentials."""

AWS_KEY_ID = "AKIA" + "IOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
GITHUB_PAT = "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
GITLAB_PAT = "gl" + "pat-" + "x9Y8w7V6u5T4s3R2q1P0"
SLACK_BOT = "xo" + "xb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
STRIPE_LIVE = "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
GOOGLE_API = "AI" + "za" + "SyD-EXAMPLEexampleEXAMPLEexample123"
JWT = (
    "ey" + "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0LXVzZXIiLCJyb2xlIjoiYWRtaW4ifQ."
    "c2lnbmF0dXJlLWV4YW1wbGUtbm90LXJlYWw"
)
PRIVATE_KEY = (
    "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAAexampleexampleexampleexampleexample\n"
    "-----END " + "OPENSSH PRIVATE KEY-----"
)
DB_URL = "postgres://app_user:" + "Sup3rS3cretPassw0rd" + "@db.internal.example:5432/prod"
