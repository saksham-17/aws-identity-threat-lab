"""
enrich.py — adds analyst-useful derived context to a normalized event.
Pure function: dict in, dict out. No I/O, no AWS calls, no judgment
about severity (that's severity.py).
"""
from typing import Dict, Any

WEAK_IDENTITIES = {
    "hannah-helpdesk",
    "alice-dev",
    "omar-ops",
    "carol-analyst",
    "alex-admin",
}

POWERFUL_POLICY_SUBSTRINGS = [
    "AdministratorAccess",
    "idlab-ops-broad",
    "idlab-dev-iam-edit",
]

OVER_TRUSTED_ROLE_SUBSTRINGS = [
    "idlab-legacy-ops-role",
]


def _actor_name_from_arn(arn: str) -> str:
    if not arn:
        return ""
    return arn.rstrip("/").split("/")[-1]


def enrich(event: Dict[str, Any]) -> Dict[str, Any]:
    enriched = dict(event)  # don't mutate the caller's dict

    access_key_id = event.get("access_key_id") or ""
    enriched["key_type"] = (
        "temporary" if access_key_id.startswith("ASIA")
        else "long_term" if access_key_id.startswith("AKIA")
        else "none"
    )

    actor_name = event.get("actor_username") or _actor_name_from_arn(event.get("actor_arn") or "")
    enriched["actor_name"] = actor_name
    enriched["is_known_weak_identity"] = actor_name in WEAK_IDENTITIES

    user_agent = (event.get("user_agent") or "")
    enriched["is_terraform_actor"] = "terraform" in user_agent.lower()
    enriched["is_console_event"] = event.get("event_name") == "ConsoleLogin"

    policy_arn = str(event.get("request_parameters", {}).get("policyArn", ""))
    enriched["is_admin_policy_target"] = any(
        s in policy_arn for s in POWERFUL_POLICY_SUBSTRINGS
    )

    role_arn = str(event.get("request_parameters", {}).get("roleArn", ""))
    enriched["is_over_trusted_role"] = any(
        s in role_arn for s in OVER_TRUSTED_ROLE_SUBSTRINGS
    )

    # Attack 1 discriminator: who performed the call vs. who the key is FOR
    target_user = event.get("request_parameters", {}).get("userName")
    enriched["cross_identity_target"] = bool(
        target_user and actor_name and target_user != actor_name
    )

    # Attack 4: MFA usage is only meaningful on console logins
    mfa = event.get("additional_event_data", {}).get("MFAUsed")
    enriched["mfa_used"] = mfa if event.get("event_name") == "ConsoleLogin" else None

    enriched["call_succeeded"] = event.get("error_code") in (None, "")

    return enriched
