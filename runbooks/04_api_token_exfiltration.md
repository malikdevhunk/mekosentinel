# Runbook 04: OAuth / API Key Exfiltration & Replay
## Detection Signatures
- Service API key invoked from an unseen cloud egress CIDR (AWS/GCP/Hetzner) outside registered allowlist.
- Simultaneous parallel calls from two geographically impossible regions within <60 seconds.
- Sudden enumeration of /v1/customers, /v1/payouts, or /v1/webhooks/secrets endpoints.
## Containment Playbook
1. Execute immediate BLOCK_AND_REVOKE on the leaked API key and rotate signing secret.
2. Snapshot forensic request headers and store tamper-evident report via Meko artifact_put.
3. Broadcast compromised key prefix + egress CIDR to all gateway agents via Meko collective memory.
