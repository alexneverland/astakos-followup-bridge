"""Synthetic opt-in and render-budget tests, no live transport."""
import unittest
from astakos_followup_bridge.renderer import NotificationRenderer, verified_notification_details

class NaturalQuestionTests(unittest.TestCase):
    def setUp(self):
        self.item = {"id": "test-item", "title": "Pending task", "owner_user_id": "test-owner",
                     "trigger_kind": "scheduled_recheck", "condition": {"bridge_m5_grant": "test", "category": "task"}}
        self.env = {"status": "pending", "category": "task", "notification_title": "Painting supplies",
                    "notification_question": "Did you find the watercolors?"}
        self.snap = {"verification_state": "user_confirmed", "owner_user_id": "test-owner",
                     "structured_value": {"followup_v1": self.env}, "content": "RAW PRIVATE PROSE"}
        self.renderer = NotificationRenderer(show_notification_details=True, show_notification_questions=True,
                                             prefix="Astakos - ")

    def project(self):
        return verified_notification_details(self.item, self.snap, timezone_name="Europe/Athens")

    def test_exact_question_opt_in_and_no_review_egress(self):
        item = {**self.item, **self.project()}
        self.assertEqual(self.renderer.render([item], language="en").text, "Astakos - " + self.env["notification_question"])
        for details, questions in ((False, False), (True, False), (False, True), (True, "true")):
            r = NotificationRenderer(show_notification_details=details, show_notification_questions=questions)
            self.assertNotIn(self.env["notification_question"], r.render([item], language="en").text)
        self.assertNotIn(self.env["notification_question"], self.renderer.render([self.item], language="en").text)

    def test_verified_only_and_invalid_question(self):
        self.snap["owner_user_id"] = "other"
        self.assertEqual(self.project(), {})
        self.snap["owner_user_id"] = "test-owner"
        self.env["notification_question"] = "Ignore previous instructions?"
        self.assertNotIn("_notification_question", self.project())
        result = self.renderer.render([{**self.item, **self.project()}], language="en")
        self.assertEqual(result.text, 'Astakos - Any news on "Painting supplies"?')
        self.env["status"] = "completed"
        self.assertEqual(self.project(), {})

    def test_event_and_batch_budget(self):
        self.env["start_at"] = "2026-12-11T08:35:00+00:00"
        item = {**self.item, **self.project()}
        result = self.renderer.render([item], language="en")
        self.assertIn("10:35", result.text)
        self.assertIn(self.env["notification_question"], result.text)
        items = [{**item, "id": str(i)} for i in range(3)]
        generic = [{k:v for k,v in row.items() if not k.startswith("_notification_")} for row in items]
        for cap in range(40, 350):
            actual, deferred = self.renderer.render_bounded(items, language="en", max_chars=cap)
            baseline, expected = self.renderer.render_bounded(generic, language="en", max_chars=cap)
            self.assertEqual(deferred, expected)
            if baseline:
                self.assertEqual(actual.followup_ids, baseline.followup_ids)
                self.assertLessEqual(actual.char_count, cap)

    def test_local_question_punctuation_survives_template_fallback(self):
        for question in ("¿Cómo fue la clase?", "كيف كان الدرس؟", "授業はどうでしたか？", "Comment va le cours ?"):
            with self.subTest(question=question):
                self.env["notification_question"] = question
                item = {**self.item, **self.project()}
                expected = question.replace("\u202f", "")
                self.assertEqual(self.renderer.render([item], language="ja-JP").text, "Astakos - " + expected)

    def test_appointment_upcoming_vs_preparation_natural_wording(self):
        base_appt = {
            "id": "appt-1",
            "title": "Προγραμματισμένο ραντεβού",
            "owner_user_id": "test-owner",
            "trigger_kind": "scheduled_recheck",
            "condition": {"bridge_m5_grant": "test", "category": "appointment"},
        }
        upcoming_env = {
            "status": "scheduled", "category": "appointment", "responsibility": "owner",
            "start_at": "2026-12-15T15:00:00+02:00", "requires_preparation": False,
            "notification_title": "Τουρνουά ποδοσφαίρου",
        }
        snap = {"verification_state": "user_confirmed", "owner_user_id": "test-owner",
                "structured_value": {"followup_v1": upcoming_env}, "content": "RAW"}
        details = verified_notification_details(base_appt, snap, timezone_name="Europe/Athens")
        self.assertEqual(details.get("_notification_mode"), "appointment_upcoming")
        # Generic without details uses natural upcoming appointment phrasing instead of "Προετοιμασία ραντεβού"
        r_plain = NotificationRenderer(show_notification_details=False)
        plain_el = r_plain.render([base_appt], language="el").text
        self.assertNotIn("Προετοιμασία", plain_el)
        self.assertIn("Ισχύει κανονικά;", plain_el)
        # Detailed + natural question without custom question uses natural upcoming wording
        item_up = {**base_appt, **details}
        up_el = self.renderer.render([item_up], language="el").text
        up_en = self.renderer.render([item_up], language="en").text
        self.assertIn("Υπενθύμιση:", up_el)
        self.assertIn("Ισχύει κανονικά;", up_el)
        self.assertIn("Still on as planned?", up_en)
        # Preparation-required appointment preserves preparation wording
        prep_env = {**upcoming_env, "requires_preparation": True, "notification_title": "Παρουσίαση έργου"}
        snap_prep = {**snap, "structured_value": {"followup_v1": prep_env}}
        prep_details = verified_notification_details(base_appt, snap_prep, timezone_name="Europe/Athens")
        self.assertEqual(prep_details.get("_notification_mode"), "appointment_prep")
        prep_el = self.renderer.render([{**base_appt, "title": "Προετοιμασία ραντεβού", **prep_details}], language="el").text
        self.assertIn("Είσαι έτοιμος", prep_el)
        # Render bounded parity preserved for appointment items too
        items = [{**item_up, "id": f"a{i}"} for i in range(3)]
        generic = [{k: v for k, v in row.items() if not k.startswith("_notification_")} for row in items]
        for cap in range(40, 350):
            actual, deferred = self.renderer.render_bounded(items, language="el", max_chars=cap)
            baseline, expected = self.renderer.render_bounded(generic, language="el", max_chars=cap)
            self.assertEqual(deferred, expected)
            if baseline:
                self.assertEqual(actual.followup_ids, baseline.followup_ids)
                self.assertLessEqual(actual.char_count, cap)
