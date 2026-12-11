from __future__ import annotations

import unittest

from sentinel.logging.audit import audit_log_category


class AuditRoutingTests(unittest.TestCase):
    def test_audit_actions_use_their_configured_categories(self) -> None:
        self.assertEqual(audit_log_category("automod_rule_delete"), "audit")
        self.assertEqual(audit_log_category("channel_update"), "audit")
        self.assertEqual(audit_log_category("member_move"), "voice_logs")
        self.assertEqual(audit_log_category("member_role_update"), "moderation")
        self.assertEqual(audit_log_category("ban"), "moderation")
        self.assertEqual(audit_log_category("message_delete"), "audit")
        self.assertEqual(audit_log_category("message_bulk_delete"), "moderation")
        self.assertEqual(audit_log_category("automod_timeout_member"), "moderation")
        self.assertEqual(audit_log_category("member_update", changes={"mute": {}}), "voice_logs")
        self.assertEqual(audit_log_category("member_update", changes={"nick": {}}), "moderation")
        self.assertEqual(audit_log_category("member_update", changes={"avatar": {}}), "audit")


if __name__ == "__main__":
    unittest.main()
