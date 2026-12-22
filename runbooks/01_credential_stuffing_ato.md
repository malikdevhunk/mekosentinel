# Runbook 01: Distributed Credential Stuffing & Account Takeover (ATO)
## Detection Signatures
- High-velocity login failures across >25 distinct user accounts from residential proxy ASNs (e.g., AS49877, AS209854) within 180 seconds.
- JA4 TLS fingerprint reuse across rotating IPv4 subnets with identical Accept-Language and headless Chromium headers.
- Successful login immediately followed by MFA device enrollment or payout IBAN mutation within 90 seconds.
## Containment Playbook
1. Execute BLOCK_AND_REVOKE on all active refresh tokens for compromised account_id.
2. Quarantine source JA4 fingerprint + ASN prefix for 6 hours.
3. Require hardware passkey or out-of-band identity verification before payout unlock.
4. Record attacker TTP signature in shared Meko collective memory so payments and API agents inherit the block immediately.
