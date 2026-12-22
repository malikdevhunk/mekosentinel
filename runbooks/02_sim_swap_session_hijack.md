# Runbook 02: SIM-Swap & SMS OTP Session Hijacking
## Detection Signatures
- Carrier HLR/IMSI change detected within 24 hours prior to password reset request.
- Sudden switch from iOS native app biometric session to mobile web SMS-OTP login from a different metro area.
- Rapid addition of external crypto withdrawal address or wire beneficiary immediately after OTP reset.
## Containment Playbook
1. Freeze outbound transfers and issue BLOCK_AND_REVOKE on newly minted web session tokens.
2. Disable SMS OTP fallback on the affected account; require STEP_UP_MFA via authenticator app or biometric re-verification.
3. Share IMSI-change + device-drift signal into Meko collective memory across auth and payments agents.
