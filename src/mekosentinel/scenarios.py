from __future__ import annotations

from mekosentinel.models import SecurityAlert


def build_attack_scenarios() -> list[SecurityAlert]:
    """
    12 realistic multi-wave fraud & account-takeover alerts across 4 independent specialist agents:
    - Wave 1 (alerts 1-6): Novel attacker infrastructure / TTPs hitting one channel for the first time.
      Agents detect context gaps, triage against runbooks, contain, write collective memories,
      promote high-confidence indicators to the shared KB, and store SHA-256 forensic artifacts.
    - Wave 2 (alerts 7-12): The SAME attacker infrastructure pivots to DIFFERENT channels & agents.
      With Meko collective memory, the receiving agent immediately recalls the prior agent's
      learning via context_search, closes the gap, and executes high-confidence containment
      while saving >80% tokens vs full-context replay.
    """
    return [
        # ---- WAVE 1: Novel Attacker Waves ----
        SecurityAlert(
            alert_id="ALT-101",
            wave=1,
            channel="auth",
            title="JA4-t13d1516h2 Residential Proxy Credential Stuffing Burst",
            summary=(
                "42 failed logins across 31 EU accounts in 95 seconds from AS209854 "
                "using JA4 fingerprint t13d1516h2_8daaf6152771_e5627efa2ab1 followed by IBAN change attempt."
            ),
            indicators=["AS209854", "t13d1516h2_8daaf6152771_e5627efa2ab1", "credential-stuffing", "IBAN-change"],
            target_agent="mekosentinel:auth-agent",
            account_id="acct_eu_8821",
            region="DE",
            severity="critical",
        ),
        SecurityAlert(
            alert_id="ALT-102",
            wave=1,
            channel="payments",
            title="EU BIN 453912 3DS2 ACS Timeout Fallback Exploit",
            summary=(
                "Burst of 19 sub-EUR 1.50 probes on EU BIN 453912 intentionally triggering 3DS ACS timeout "
                "to force non-3DS merchant retry fallback from device hash dev_fp_99a4c."
            ),
            indicators=["BIN-453912", "3DS-timeout-fallback", "dev_fp_99a4c", "PSD2-bypass"],
            target_agent="mekosentinel:payments-agent",
            account_id="acct_fr_4409",
            region="FR",
            severity="high",
        ),
        SecurityAlert(
            alert_id="ALT-103",
            wave=1,
            channel="api_gateway",
            title="Exfiltrated Service Key Replay from Hetzner Egress 95.216.144.0/24",
            summary=(
                "Production API key pk_live_77x9 invoked simultaneously from Mumbai and Helsinki "
                "(95.216.144.82) enumerating /v1/payouts and /v1/webhooks/secrets."
            ),
            indicators=["95.216.144.82", "pk_live_77x9", "impossible-travel", "webhook-secret-enum"],
            target_agent="mekosentinel:gateway-agent",
            account_id="org_fin_204",
            region="IN",
            severity="critical",
        ),
        SecurityAlert(
            alert_id="ALT-104",
            wave=1,
            channel="mobile_sdk",
            title="Post-SIM-Swap IMSI Drift + SMS OTP Reset to Web Session",
            summary=(
                "Carrier HLR reported IMSI change 3 hours ago on acct_uk_5190; user abandoned biometric iOS app "
                "and requested SMS OTP reset from mobile web UA Chrome/131-Android-SimBox."
            ),
            indicators=["IMSI-drift-3h", "Chrome/131-Android-SimBox", "SMS-OTP-reset", "crypto-whitelist"],
            target_agent="mekosentinel:mobile-agent",
            account_id="acct_uk_5190",
            region="GB",
            severity="critical",
        ),
        SecurityAlert(
            alert_id="ALT-105",
            wave=1,
            channel="payments",
            title="Synthetic Onboarding Ring with Shared Canvas Hash cv_881f2e",
            summary=(
                "Seven accounts onboarded within 14 minutes sharing canvas hash cv_881f2e and KYC PDF producer "
                "PhantomDocGen-4.2 initiating synchronized instant-payout withdrawals."
            ),
            indicators=["cv_881f2e", "PhantomDocGen-4.2", "synthetic-bust-out", "instant-payout-ring"],
            target_agent="mekosentinel:payments-agent",
            account_id="acct_us_7731",
            region="US",
            severity="high",
        ),
        SecurityAlert(
            alert_id="ALT-106",
            wave=1,
            channel="api_gateway",
            title="GraphQL Batch Introspection & Session Cookie Replay Cluster",
            summary=(
                "Automated GraphQL batching (180 aliased mutations/req) replaying stolen __Host-session cookies "
                "from residential exit AS49877 targeting balance transfer mutations."
            ),
            indicators=["AS49877", "graphql-alias-batch", "session-cookie-replay", "transfer-mutation"],
            target_agent="mekosentinel:gateway-agent",
            account_id="acct_sg_3112",
            region="SG",
            severity="high",
        ),
        # ---- WAVE 2: Cross-Agent Attacker Pivot (Different Agent Receives Each Alert!) ----
        SecurityAlert(
            alert_id="ALT-201",
            wave=2,
            channel="payments",
            title="Cross-Channel Payout Attempt from JA4 t13d1516h2_8daaf6152771_e5627efa2ab1",
            summary=(
                "Instant SEPA payout of EUR 9,400 initiated from AS209854 carrying exact JA4 fingerprint "
                "t13d1516h2_8daaf6152771_e5627efa2ab1 previously flagged by auth-agent."
            ),
            indicators=["AS209854", "t13d1516h2_8daaf6152771_e5627efa2ab1", "SEPA-instant-payout"],
            target_agent="mekosentinel:payments-agent",
            account_id="acct_eu_9044",
            region="NL",
            severity="critical",
        ),
        SecurityAlert(
            alert_id="ALT-202",
            wave=2,
            channel="auth",
            title="Account Login Using Device Hash dev_fp_99a4c After BIN 453912 Probe",
            summary=(
                "New checkout session login from device hash dev_fp_99a4c attempting to bind EU BIN 453912 "
                "and disable 3DS challenge preferences."
            ),
            indicators=["BIN-453912", "dev_fp_99a4c", "3DS-timeout-fallback"],
            target_agent="mekosentinel:auth-agent",
            account_id="acct_fr_5512",
            region="FR",
            severity="high",
        ),
        SecurityAlert(
            alert_id="ALT-203",
            wave=2,
            channel="payments",
            title="Webhook Payout Triggered from Hetzner Egress 95.216.144.82",
            summary=(
                "Outbound merchant settlement API call originating from 95.216.144.82 using rotated token "
                "linked to org_fin_204 after earlier pk_live_77x9 exfiltration."
            ),
            indicators=["95.216.144.82", "pk_live_77x9", "settlement-trigger"],
            target_agent="mekosentinel:payments-agent",
            account_id="org_fin_204",
            region="DE",
            severity="critical",
        ),
        SecurityAlert(
            alert_id="ALT-204",
            wave=2,
            channel="payments",
            title="Crypto Withdrawal Whitelist Request from Chrome/131-Android-SimBox",
            summary=(
                "High-value USDC withdrawal whitelist attempt from Chrome/131-Android-SimBox on account "
                "showing fresh IMSI-drift-3h signal."
            ),
            indicators=["IMSI-drift-3h", "Chrome/131-Android-SimBox", "crypto-whitelist"],
            target_agent="mekosentinel:payments-agent",
            account_id="acct_uk_6204",
            region="GB",
            severity="critical",
        ),
        SecurityAlert(
            alert_id="ALT-205",
            wave=2,
            channel="mobile_sdk",
            title="Mobile KYC Submission with PhantomDocGen-4.2 and Canvas cv_881f2e",
            summary=(
                "New mobile SDK onboarding upload exhibiting canvas hash cv_881f2e and PDF producer "
                "PhantomDocGen-4.2 linked to synthetic bust-out ring."
            ),
            indicators=["cv_881f2e", "PhantomDocGen-4.2", "synthetic-bust-out"],
            target_agent="mekosentinel:mobile-agent",
            account_id="acct_us_8190",
            region="US",
            severity="high",
        ),
        SecurityAlert(
            alert_id="ALT-206",
            wave=2,
            channel="auth",
            title="Session Refresh Replay from Residential Exit AS49877",
            summary=(
                "Suspicious cookie refresh & transfer-mutation preflight from AS49877 matching "
                "prior GraphQL alias batch session-cookie-replay attacker."
            ),
            indicators=["AS49877", "session-cookie-replay", "graphql-alias-batch"],
            target_agent="mekosentinel:auth-agent",
            account_id="acct_sg_4099",
            region="SG",
            severity="high",
        ),
    ]
