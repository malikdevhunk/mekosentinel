# Runbook 03: EU Card-Testing & 3DS2 Frictionless Bypass
## Detection Signatures
- Burst of sub-EUR 2.00 authorization probes targeting EU BIN ranges (4539xx, 5273xx) requesting 3DS2 TRA exemption.
- Repeated 3DS ACS timeout followed by immediate fallback to non-3DS merchant retry endpoint.
- Device fingerprint mismatch between billing country (DE/FR/NL) and IP geolocation.
## Containment Playbook
1. Force mandatory PSD2 SCA challenge (STEP_UP_MFA) and disable 3DS timeout fallback.
2. Block BIN-probing merchant session and revoke ephemeral checkout tokens.
3. Promote verified BIN-prefix + fallback-exploit pattern to Meko shared knowledge base.
