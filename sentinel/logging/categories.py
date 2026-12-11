LOG_CATEGORIES = (
    ("moderation", "Moderation"),
    ("security", "Security"),
    ("voice_logs", "Voice activity"),
    ("audit", "Audit log"),
    ("bot_updates", "Bot updates"),
)

LOG_CATEGORY_LABELS = dict(LOG_CATEGORIES)

LEGACY_CATEGORIES = {
    "raid_monitor": "security",
    "anti_nuke": "security",
    "anti_spam": "moderation",
    "incident_response": "security",
    "suspicious_activity": "security",
    "member_activity": "audit",
    "rule_logs": "audit",
    "channel_logs": "audit",
    "security_reports": "security",
    "bot_errors": "audit",
}


def log_category(category: str) -> str:
    return LEGACY_CATEGORIES.get(category, category if category in LOG_CATEGORY_LABELS else "audit")
