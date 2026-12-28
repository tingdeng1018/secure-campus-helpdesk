import tempfile
import unittest
from pathlib import Path

from app.models import execute_write, fetch_all, init_db
from app.tickets.service import (
    create_ticket,
    get_ticket,
    get_ticket_status_history,
    list_tickets,
    update_ticket_admin,
)


class TicketServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "secure_helpdesk.db"
        init_db(self.db_path)
        self.user_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("student1", "student1@example.edu", "hash", "student"),
            self.db_path,
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_student_can_create_ticket_with_parameterized_fields(self):
        ticket_id = create_ticket(
            db_path=self.db_path,
            user_id=self.user_id,
            title="Projector failure",
            category="IT",
            description="Room B projector is not displaying.",
            image_path="/static/uploads/projector.jpg",
        )

        ticket = get_ticket(self.db_path, ticket_id)

        self.assertEqual(ticket["title"], "Projector failure")
        self.assertEqual(ticket["status"], "Submitted")
        self.assertEqual(ticket["priority"], "Medium")
        self.assertEqual(ticket["image_path"], "/static/uploads/projector.jpg")
        history = get_ticket_status_history(self.db_path, ticket_id)
        self.assertEqual(history[0]["old_status"], None)
        self.assertEqual(history[0]["new_status"], "Submitted")
        self.assertEqual(history[0]["changed_by"], self.user_id)

    def test_list_tickets_filters_by_status_and_priority(self):
        first_id = create_ticket(
            self.db_path,
            self.user_id,
            "WiFi issue",
            "IT",
            "WiFi is unstable.",
        )
        second_id = create_ticket(
            self.db_path,
            self.user_id,
            "Lab PC issue",
            "IT",
            "Lab PC will not boot.",
        )
        update_ticket_admin(
            self.db_path,
            ticket_id=second_id,
            status="In-Progress",
            priority="High",
            internal_notes="Assigned to technician.",
        )

        rows = list_tickets(
            self.db_path,
            status="In-Progress",
            priority="High",
            sort_by="created_at",
            sort_dir="desc",
        )

        self.assertEqual([row["id"] for row in rows], [second_id])
        self.assertNotIn(first_id, [row["id"] for row in rows])

    def test_admin_can_update_ticket_status_priority_and_notes(self):
        ticket_id = create_ticket(
            self.db_path,
            self.user_id,
            "Printer jam",
            "IT",
            "Library printer is jammed.",
        )

        update_ticket_admin(
            self.db_path,
            ticket_id=ticket_id,
            status="In-Progress",
            priority="High",
        )

        update_ticket_admin(
            self.db_path,
            ticket_id=ticket_id,
            status="Resolved",
            priority="Critical",
            internal_notes="Replaced damaged roller.",
        )

        ticket = get_ticket(self.db_path, ticket_id)
        self.assertEqual(ticket["status"], "Resolved")
        self.assertEqual(ticket["priority"], "Critical")
        self.assertEqual(ticket["internal_notes"], "Replaced damaged roller.")

    def test_admin_update_records_status_history_and_audit_log(self):
        admin_id = execute_write(
            """
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("admin", "admin@example.edu", "hash", "admin"),
            self.db_path,
        )
        ticket_id = create_ticket(
            self.db_path,
            self.user_id,
            "Door issue",
            "Other",
            "Door is stuck",
        )

        update_ticket_admin(
            self.db_path,
            ticket_id=ticket_id,
            status="In-Progress",
            priority="High",
            internal_notes="Assigned to facilities.",
            actor_user_id=admin_id,
        )

        history = get_ticket_status_history(self.db_path, ticket_id)
        audits = fetch_all(
            """
            SELECT action, target_type, target_id, actor_user_id
            FROM audit_logs
            WHERE target_type = ? AND target_id = ?
            """,
            ("ticket", ticket_id),
            self.db_path,
        )
        updated_history = next(
            item for item in history if item["new_status"] == "In-Progress"
        )
        self.assertEqual(updated_history["old_status"], "Submitted")
        self.assertEqual(updated_history["changed_by"], admin_id)
        self.assertEqual(audits[0]["action"], "ticket.update")
        self.assertEqual(audits[0]["actor_user_id"], admin_id)

    def test_invalid_admin_status_is_rejected(self):
        ticket_id = create_ticket(
            self.db_path,
            self.user_id,
            "Keyboard issue",
            "IT",
            "Keyboard keys are stuck.",
        )

        with self.assertRaises(ValueError):
            update_ticket_admin(
                self.db_path,
                ticket_id=ticket_id,
                status="Deleted",
                priority="Low",
                internal_notes="Invalid status attempt.",
            )

    def test_submitted_ticket_cannot_jump_directly_to_closed(self):
        ticket_id = create_ticket(
            self.db_path,
            self.user_id,
            "Lighting issue",
            "Other",
            "Light is flickering.",
        )

        with self.assertRaises(ValueError):
            update_ticket_admin(
                self.db_path,
                ticket_id=ticket_id,
                status="Closed",
                priority="Low",
                internal_notes="Invalid lifecycle jump.",
            )

    def test_status_transitions_reject_skips_backtracking_and_reopening(self):
        ticket_id = create_ticket(
            self.db_path, self.user_id, "Projector issue", "IT", "No image."
        )
        for status in ("Resolved", "Closed"):
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, "Invalid status transition"):
                update_ticket_admin(self.db_path, ticket_id, status, "Medium")

        for status in ("In-Progress", "Resolved", "Closed"):
            update_ticket_admin(self.db_path, ticket_id, status, "Medium")
        with self.assertRaisesRegex(ValueError, "Invalid status transition"):
            update_ticket_admin(self.db_path, ticket_id, "In-Progress", "High")
        self.assertEqual(get_ticket(self.db_path, ticket_id)["status"], "Closed")

    def test_same_status_can_update_priority(self):
        ticket_id = create_ticket(self.db_path, self.user_id, "Mouse issue", "IT", "Broken")
        update_ticket_admin(self.db_path, ticket_id, "Submitted", "High")
        self.assertEqual(get_ticket(self.db_path, ticket_id)["priority"], "High")

    def test_create_ticket_rejects_blank_required_fields(self):
        with self.assertRaises(ValueError):
            create_ticket(
                self.db_path,
                self.user_id,
                "   ",
                "IT",
                "Keyboard keys are stuck.",
            )

    def test_create_ticket_enforces_report_categories_and_field_lengths(self):
        with self.assertRaisesRegex(ValueError, "Invalid category"):
            create_ticket(
                self.db_path,
                self.user_id,
                "Projector issue",
                "AV Equipment",
                "Projector is not working.",
            )
        with self.assertRaises(ValueError):
            create_ticket(
                self.db_path,
                self.user_id,
                "A" * 201,
                "IT",
                "Network issue.",
            )

    def test_admin_internal_note_length_matches_report_limit(self):
        ticket_id = create_ticket(
            self.db_path,
            self.user_id,
            "Network issue",
            "IT",
            "No connection in room 2.",
        )
        with self.assertRaisesRegex(ValueError, "1000 characters"):
            update_ticket_admin(
                self.db_path,
                ticket_id=ticket_id,
                status="Submitted",
                priority="Medium",
                internal_notes="x" * 1001,
            )

    def test_sort_field_uses_safe_whitelist(self):
        create_ticket(
            self.db_path,
            self.user_id,
            "Mouse issue",
            "IT",
            "Mouse pointer jumps.",
        )

        with self.assertRaises(ValueError):
            list_tickets(
                self.db_path,
                sort_by="created_at; DROP TABLE tickets; --",
                sort_dir="desc",
            )
