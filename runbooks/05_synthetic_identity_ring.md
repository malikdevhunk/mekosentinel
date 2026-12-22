# Runbook 05: Synthetic Identity Onboarding & Bust-Out Ring
## Detection Signatures
- Multiple newly onboarded accounts sharing identical device canvas hash, email domain pattern, or bank routing prefix.
- Coordinated micro-deposits followed by synchronized high-value ACH/instant-payout withdrawal requests.
- KYC document metadata showing identical PDF producer software and creation timestamps within minutes.
## Containment Playbook
1. Place ring-wide payout hold and execute BLOCK_AND_REVOKE on linked cluster accounts.
2. Link all cluster indicators (canvas hash, PDF producer, routing prefix) into Meko shared memory and promote to knowledge base.
3. Attach cluster graph forensic JSON artifact via Meko artifact_put for compliance audit.
