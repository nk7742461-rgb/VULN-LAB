import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import database


class DatabaseSecurityTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(
            self.temp_dir.name,
            "test_security.db"
        )

        self.db_patch = patch.object(
            database,
            "DATABASE_PATH",
            self.db_path
        )
        self.db_patch.start()

        database.init_db()

        self.user1 = database.create_user(
            "testuser_one",
            "one@example.test",
            "TestPassword123!"
        )

        self.user2 = database.create_user(
            "testuser_two",
            "two@example.test",
            "TestPassword456!"
        )

        self.website1 = database.add_website(
            self.user1,
            "User One Website",
            "https://one.example.test"
        )

        self.website2 = database.add_website(
            self.user2,
            "User Two Website",
            "https://two.example.test"
        )

    def tearDown(self):
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def assessment(self, risk="LOW"):
        return {
            "scan_time": "2026-12-02 12:00:00",
            "status_code": 200,
            "issues": 2,
            "risk_level": risk,
            "results": [
                {
                    "name": "HTTPS",
                    "status": "PASS",
                    "details": "HTTPS enabled"
                }
            ]
        }

    def test_users_are_isolated(self):
        websites1 = database.get_user_websites(self.user1)
        websites2 = database.get_user_websites(self.user2)

        self.assertEqual(len(websites1), 1)
        self.assertEqual(len(websites2), 1)

        self.assertEqual(websites1[0]["id"], self.website1)
        self.assertEqual(websites2[0]["id"], self.website2)

    def test_cross_user_website_access_is_blocked(self):
        self.assertIsNone(
            database.get_website_by_id(
                self.website1,
                self.user2
            )
        )

        self.assertFalse(
            database.update_website(
                self.website1,
                self.user2,
                "Unauthorized Change",
                "https://changed.example.test"
            )
        )

        self.assertFalse(
            database.delete_website(
                self.website1,
                self.user2
            )
        )

        self.assertIsNotNone(
            database.get_website_by_id(
                self.website1,
                self.user1
            )
        )

    def test_scan_cannot_be_saved_to_another_users_website(self):
        with self.assertRaises(ValueError):
            database.save_scan(
                self.assessment(),
                self.user2,
                self.website1
            )

        self.assertEqual(
            len(database.get_scan_history(self.user2)),
            0
        )

    def test_scan_history_and_exports_are_isolated(self):
        scan1 = database.save_scan(
            self.assessment("LOW"),
            self.user1,
            self.website1
        )

        database.save_scan(
            self.assessment("HIGH"),
            self.user2,
            self.website2
        )

        self.assertEqual(
            len(database.get_scan_history(self.user1)),
            1
        )

        self.assertEqual(
            len(database.get_scan_history(self.user2)),
            1
        )

        self.assertIsNotNone(
            database.get_scan_by_id(scan1, self.user1)
        )

        self.assertIsNone(
            database.get_scan_by_id(scan1, self.user2)
        )

        self.assertEqual(
            len(database.export_scan_history(self.user1)),
            1
        )

        self.assertEqual(
            database.get_scan_statistics(self.user1)["total_scans"],
            1
        )

    def test_legacy_unassigned_scan_is_not_exposed(self):
        with database.get_connection() as connection:
            cursor = connection.execute("""
                INSERT INTO scan_history (
                    scan_time,
                    status_code,
                    issues,
                    risk_level,
                    results,
                    user_id,
                    website_id
                )
                VALUES (?, ?, ?, ?, ?, NULL, NULL)
            """, (
                "2025-01-01 10:00:00",
                200,
                5,
                "HIGH",
                "[]"
            ))

            legacy_id = cursor.lastrowid

        self.assertEqual(
            len(database.get_scan_history(self.user1)),
            0
        )

        self.assertEqual(
            len(database.get_scan_history(self.user2)),
            0
        )

        with database.get_connection() as connection:
            row = connection.execute(
                "SELECT user_id FROM scan_history WHERE id = ?",
                (legacy_id,)
            ).fetchone()

        self.assertIsNone(row["user_id"])

    def test_deleting_website_preserves_scan_history(self):
        scan_id = database.save_scan(
            self.assessment(),
            self.user1,
            self.website1
        )

        self.assertTrue(
            database.delete_website(
                self.website1,
                self.user1
            )
        )

        scan = database.get_scan_by_id(
            scan_id,
            self.user1
        )

        self.assertIsNotNone(scan)
        self.assertIsNone(scan["website_id"])

    def test_passwords_are_hashed_and_verified(self):
        user = database.get_user_by_email(
            "one@example.test"
        )

        self.assertIsNotNone(user)
        self.assertNotEqual(
            user["password_hash"],
            "TestPassword123!"
        )

        self.assertIsNotNone(
            database.verify_user_password(
                "one@example.test",
                "TestPassword123!"
            )
        )

        self.assertIsNone(
            database.verify_user_password(
                "one@example.test",
                "WrongPassword123!"
            )
        )


if __name__ == "__main__":
    unittest.main()
