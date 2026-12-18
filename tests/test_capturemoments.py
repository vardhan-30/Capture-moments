import json
import os
import tempfile
import threading
import unittest
from datetime import date, timedelta

import boto3
from botocore.stub import Stubber

from app import (
    CloudWatchReporter,
    DynamoStore,
    LocalStore,
    NotificationService,
    SlotOverlapError,
    SlotProtectedError,
    SlotTakenError,
    create_app,
    seed_demo_data,
)


class CaptureMomentsLocalTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test.db")
        self.logs_dir = os.path.join(self.tmp_dir.name, "logs")
        self.upload_dir = os.path.join(self.tmp_dir.name, "uploads")
        self.app = create_app(
            {
                "TESTING": True,
                "LOCAL_DB_PATH": self.db_path,
                "LOGS_DIR": self.logs_dir,
                "UPLOAD_DIR": self.upload_dir,
                "APP_MODE": "local",
                "STORAGE_BACKEND": "local",
                "NOTIFICATION_BACKEND": "local",
                "CLOUDWATCH_ENABLED": False,
                "WTF_CSRF_ENABLED": True,
                "CSRF_ENABLED": True,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _get_csrf(self, html_bytes: bytes) -> str:
        html = html_bytes.decode("utf-8")
        marker = 'name="csrf_token" value="'
        start = html.find(marker)
        self.assertNotEqual(start, -1, "CSRF token input not found in form")
        start += len(marker)
        end = html.find('"', start)
        return html[start:end]

    def _get_hidden_value(self, html_bytes: bytes, field_name: str) -> str:
        html = html_bytes.decode("utf-8")
        marker = f'name="{field_name}" value="'
        start = html.find(marker)
        self.assertNotEqual(start, -1, f"Hidden field {field_name} not found")
        start += len(marker)
        end = html.find('"', start)
        return html[start:end]

    def _register_client(
        self,
        test_client,
        email: str,
        name: str,
        password: str = "SecretPass123",
        phone: str = "+91 90000 11111",
        city: str = "Bengaluru",
        preferred_contact: str = "email",
    ):
        resp = test_client.get("/register")
        csrf = self._get_csrf(resp.data)
        return test_client.post(
            "/register",
            data={
                "csrf_token": csrf,
                "nav_action": "create",
                "full_name": name,
                "email": email,
                "phone": phone,
                "city": city,
                "preferred_contact": preferred_contact,
                "password": password,
                "confirm_password": password,
                "role": "admin",  # Attempt privilege escalation; server must ignore
            },
            follow_redirects=True,
        )

    def test_csrf_protection_rejects_missing_token(self):
        resp = self.client.post(
            "/register",
            data={
                "full_name": "Test User",
                "email": "csrf@example.com",
                "password": "Password123",
                "confirm_password": "Password123",
            },
        )
        self.assertEqual(resp.status_code, 400)

    def test_client_journey_and_isolation(self):
        # 1. Minimal homepage renders CaptureMoments + Explore CTA
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn(b"CaptureMoments", home.data)
        self.assertIn(b"Explore", home.data)
        self.assertIn(b"/explore", home.data)

        # 2. Register Client A (must be client role, not admin)
        reg_a = self._register_client(self.client, "alice@example.com", "Alice Sharma")
        self.assertEqual(reg_a.status_code, 200)
        store = self.app.extensions["store"]
        alice = store.get_user_by_email("alice@example.com")
        self.assertEqual(alice["role"], "client")
        self.assertNotEqual(alice["password_hash"], "SecretPass123")

        # 3. Browse photographer profile & select first open slot
        profile = self.client.get("/photographers/ph-ananya-rao")
        self.assertEqual(profile.status_code, 200)
        slots = store.list_slots("ph-ananya-rao", status="available")
        self.assertTrue(len(slots) >= 1)
        chosen_slot = slots[0]

        review = self.client.get(f"/book/ph-ananya-rao/{chosen_slot['slot_id']}")
        self.assertEqual(review.status_code, 200)
        csrf = self._get_csrf(review.data)
        sub_token = self._get_hidden_value(review.data, "submission_token")

        # 4. Confirm booking -> redirects to confirmation
        booked = self.client.post(
            f"/book/ph-ananya-rao/{chosen_slot['slot_id']}",
            data={
                "csrf_token": csrf,
                "submission_token": sub_token,
                "client_phone": "+91 98765 43210",
                "session_type": "Weddings",
                "session_notes": "Sunset outdoor session",
            },
            follow_redirects=True,
        )
        self.assertEqual(booked.status_code, 200)
        self.assertIn(b"You Are Booked!", booked.data)
        self.assertIn(b"Simulated Email (Local Mode)", booked.data)

        # 5. Repeated click with same submission_token must NOT create a second booking
        repeat = self.client.post(
            f"/book/ph-ananya-rao/{chosen_slot['slot_id']}",
            data={
                "csrf_token": csrf,
                "submission_token": sub_token,
                "client_phone": "+91 98765 43210",
                "session_type": "Weddings",
                "session_notes": "Sunset outdoor session",
            },
            follow_redirects=True,
        )
        self.assertEqual(repeat.status_code, 200)
        alice_bookings = store.list_bookings_for_client("alice@example.com")
        self.assertEqual(len(alice_bookings), 1)
        booking_id = alice_bookings[0]["booking_id"]

        # 6. My Bookings shows the reservation
        my_b = self.client.get("/my-bookings")
        self.assertEqual(my_b.status_code, 200)
        self.assertIn(alice_bookings[0]["booking_ref"].encode("utf-8"), my_b.data)

        # 7. Simulated emails exist ONLY for Alice & Ananya (not unrelated photographers)
        emails = store.list_local_emails()
        booking_emails = [e for e in emails if e["booking_id"] == booking_id]
        recipients = {e["recipient_email"] for e in booking_emails}
        self.assertEqual(recipients, {"alice@example.com", "ananya.rao.notify@example.com"})

        # 8. Client A is blocked from /admin
        self.assertEqual(self.client.get("/admin").status_code, 403)

        # 9. Client B cannot see or access Client A's booking
        client_b = self.app.test_client()
        self._register_client(client_b, "bob@example.com", "Bob Verma")
        my_b_bob = client_b.get("/my-bookings")
        self.assertNotIn(alice_bookings[0]["booking_ref"].encode("utf-8"), my_b_bob.data)
        self.assertEqual(client_b.get(f"/bookings/{booking_id}").status_code, 403)
        self.assertEqual(client_b.get(f"/bookings/{booking_id}/confirmation").status_code, 403)

    def test_concurrent_double_booking_prevented(self):
        store = self.app.extensions["store"]
        slot_date = (date.today() + timedelta(days=12)).strftime("%Y-%m-%d")
        race_slot = store.add_slot("ph-marcus-vance", slot_date, "15:00", "16:30", "available")

        c1 = self.app.test_client()
        c2 = self.app.test_client()
        self._register_client(c1, "race1@example.com", "Client One")
        self._register_client(c2, "race2@example.com", "Client Two")

        r1 = c1.get(f"/book/ph-marcus-vance/{race_slot['slot_id']}")
        r2 = c2.get(f"/book/ph-marcus-vance/{race_slot['slot_id']}")
        csrf1 = self._get_csrf(r1.data)
        tok1 = self._get_hidden_value(r1.data, "submission_token")
        csrf2 = self._get_csrf(r2.data)
        tok2 = self._get_hidden_value(r2.data, "submission_token")

        barrier = threading.Barrier(2)
        results = []

        def submit(tc, csrf, tok):
            barrier.wait()
            resp = tc.post(
                f"/book/ph-marcus-vance/{race_slot['slot_id']}",
                data={
                    "csrf_token": csrf,
                    "submission_token": tok,
                    "session_type": "Studio Portraits",
                    "session_notes": "Race test",
                },
                follow_redirects=False,
            )
            results.append(resp.status_code)

        t1 = threading.Thread(target=submit, args=(c1, csrf1, tok1))
        t2 = threading.Thread(target=submit, args=(c2, csrf2, tok2))
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        self.assertEqual(sorted(results), [302, 409])
        all_for_slot = [
            b
            for b in store.list_bookings_admin(photographer_id="ph-marcus-vance")
            if b["slot_id"] == race_slot["slot_id"]
        ]
        self.assertEqual(len(all_for_slot), 1)

    def test_admin_cli_schedule_overlap_protection_and_persistence(self):
        # 1. Create admin via Flask CLI command
        runner = self.app.test_cli_runner()
        cli_res = runner.invoke(
            args=[
                "create-admin",
                "--email",
                "admin@capturemoments.studio",
                "--name",
                "Studio Director",
                "--password",
                "AdminPass123",
            ]
        )
        self.assertEqual(cli_res.exit_code, 0)
        self.assertIn("Admin account created", cli_res.output)

        # 2. Sign in as admin
        login_page = self.client.get("/login")
        csrf = self._get_csrf(login_page.data)
        res = self.client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "email": "admin@capturemoments.studio",
                "password": "AdminPass123",
            },
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Studio Overview", res.data)

        # 3. Create new photographer via admin UI
        new_page = self.client.get("/admin/photographers/new")
        csrf = self._get_csrf(new_page.data)
        created = self.client.post(
            "/admin/photographers/new",
            data={
                "csrf_token": csrf,
                "name": "Priya Nair",
                "email": "priya@capturemoments.studio",
                "city": "Kochi",
                "specialties": "Editorial, Travel",
                "session_rate": "₹8,000 / session",
                "session_duration_minutes": "90",
                "tagline": "Coastal editorial portraits",
                "bio": "Natural light photographer.",
                "cover_image": "/media/images/ananya-1.jpg",
                "is_active": "on",
            },
            follow_redirects=True,
        )
        self.assertEqual(created.status_code, 200)
        self.assertIn(b"Priya Nair", created.data)

        store = self.app.extensions["store"]
        priya = [p for p in store.list_photographers() if p["name"] == "Priya Nair"][0]

        # 4. Add a slot, reject overlapping slot, block/unblock another
        future_date = (date.today() + timedelta(days=15)).strftime("%Y-%m-%d")
        sched_page = self.client.get(f"/admin/schedule?photographer_id={priya['photographer_id']}")
        csrf = self._get_csrf(sched_page.data)

        add1 = self.client.post(
            "/admin/schedule/add",
            data={
                "csrf_token": csrf,
                "photographer_id": priya["photographer_id"],
                "slot_date": future_date,
                "start_time": "10:00",
                "end_time": "11:30",
                "status": "available",
                "notes": "Morning session",
            },
            follow_redirects=True,
        )
        self.assertEqual(add1.status_code, 200)

        overlap = self.client.post(
            "/admin/schedule/add",
            data={
                "csrf_token": csrf,
                "photographer_id": priya["photographer_id"],
                "slot_date": future_date,
                "start_time": "11:00",
                "end_time": "12:30",
                "status": "available",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Conflicts with existing", overlap.data)

        # Back-to-back non-overlapping slot is allowed
        add2 = self.client.post(
            "/admin/schedule/add",
            data={
                "csrf_token": csrf,
                "photographer_id": priya["photographer_id"],
                "slot_date": future_date,
                "start_time": "11:30",
                "end_time": "13:00",
                "status": "available",
            },
            follow_redirects=True,
        )
        self.assertEqual(add2.status_code, 200)

        slots = store.list_slots(priya["photographer_id"], slot_date=future_date)
        self.assertEqual(len(slots), 2)

        # 5. Client books first slot; admin must NOT be able to block or delete it
        client_tc = self.app.test_client()
        self._register_client(client_tc, "client_priya@example.com", "Kavya Menon")
        rev = client_tc.get(f"/book/{priya['photographer_id']}/{slots[0]['slot_id']}")
        c_csrf = self._get_csrf(rev.data)
        c_tok = self._get_hidden_value(rev.data, "submission_token")
        client_tc.post(
            f"/book/{priya['photographer_id']}/{slots[0]['slot_id']}",
            data={"csrf_token": c_csrf, "submission_token": c_tok, "session_type": "Editorial"},
            follow_redirects=True,
        )

        block_booked = self.client.post(
            f"/admin/schedule/{priya['photographer_id']}/{slots[0]['slot_id']}/block",
            data={"csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertIn(b"already has a confirmed reservation", block_booked.data)

        del_booked = self.client.post(
            f"/admin/schedule/{priya['photographer_id']}/{slots[0]['slot_id']}/delete",
            data={"csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertIn(b"protected from deletion", del_booked.data)

        # Unbooked second slot CAN be blocked and unblocked
        self.client.post(
            f"/admin/schedule/{priya['photographer_id']}/{slots[1]['slot_id']}/block",
            data={"csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertEqual(
            store.get_slot(priya["photographer_id"], slots[1]["slot_id"])["status"],
            "blocked",
        )
        self.client.post(
            f"/admin/schedule/{priya['photographer_id']}/{slots[1]['slot_id']}/unblock",
            data={"csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertEqual(
            store.get_slot(priya["photographer_id"], slots[1]["slot_id"])["status"],
            "available",
        )

        # Admin reservations filter by date and photographer
        res_view = self.client.get(
            f"/admin/reservations?date={future_date}&photographer_id={priya['photographer_id']}"
        )
        self.assertEqual(res_view.status_code, 200)
        self.assertIn(b"Kavya Menon", res_view.data)

        # 6. Persistence after restart: fresh create_app on same DB preserves everything
        restarted_app = create_app(
            {
                "TESTING": True,
                "LOCAL_DB_PATH": self.db_path,
                "LOGS_DIR": self.logs_dir,
                "UPLOAD_DIR": self.upload_dir,
                "APP_MODE": "local",
                "STORAGE_BACKEND": "local",
                "NOTIFICATION_BACKEND": "local",
                "CLOUDWATCH_ENABLED": False,
            }
        )
        restarted_store = restarted_app.extensions["store"]
        self.assertIsNotNone(restarted_store.get_user_by_email("admin@capturemoments.studio"))
        self.assertEqual(len(restarted_store.list_bookings_for_client("client_priya@example.com")), 1)
        self.assertEqual(
            restarted_store.get_slot(priya["photographer_id"], slots[0]["slot_id"])["status"],
            "booked",
        )

    def test_profile_camera_gear_gallery_missing_fallback_and_admin_edit(self):
        store = self.app.extensions["store"]

        # 1. Populated demo profile shows Equipment, Selected work, credits, and no false "Shot with"
        ananya_resp = self.client.get("/photographers/ph-ananya-rao")
        self.assertEqual(ananya_resp.status_code, 200)
        self.assertIn(b"Equipment", ananya_resp.data)
        self.assertIn(b"Canon EOS R6 Mark II", ananya_resp.data)
        self.assertIn(b"Selected work", ananya_resp.data)
        self.assertIn(b"Photo via Wikimedia Commons (CC BY-SA 4.0)", ananya_resp.data)
        self.assertNotIn(b"Shot with Canon EOS R6 Mark II", ananya_resp.data)

        # 2. Profile with missing gear AND empty portfolio_images opens cleanly
        minimal = store.upsert_photographer(
            {
                "name": "Kabir Sen",
                "email": "kabir@capturemoments.studio",
                "city": "Jaipur",
                "tagline": "Minimal profile test",
                "bio": "Testing empty gear and empty portfolio fallback.",
                "specialties": ["Portraits"],
                "session_rate": "₹5,000 / session",
                "session_duration_minutes": 60,
                "cover_image": "/media/images/marcus-cover.jpg",
                "portfolio_images": [],
                "camera_model": "",
                "lenses": [],
                "gear_note": "",
                "is_active": True,
            }
        )
        minimal_resp = self.client.get(f"/photographers/{minimal['photographer_id']}")
        self.assertEqual(minimal_resp.status_code, 200)
        self.assertIn(b"Equipment details have not been listed", minimal_resp.data)
        self.assertIn(b"Portfolio photos coming soon", minimal_resp.data)
        self.assertIn(b"No sessions currently available", minimal_resp.data)

        # 3. Admin edits camera & lenses for demo photographer; public profile updates and keeps credits
        runner = self.app.test_cli_runner()
        runner.invoke(
            args=[
                "create-admin",
                "--email",
                "gearadmin@capturemoments.studio",
                "--name",
                "Gear Admin",
                "--password",
                "AdminPass123",
            ]
        )
        login_page = self.client.get("/login")
        csrf = self._get_csrf(login_page.data)
        self.client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "email": "gearadmin@capturemoments.studio",
                "password": "AdminPass123",
            },
            follow_redirects=True,
        )
        edit_page = self.client.get("/admin/photographers/ph-marcus-vance/edit")
        self.assertEqual(edit_page.status_code, 200)
        edit_csrf = self._get_csrf(edit_page.data)

        marcus = store.get_photographer("ph-marcus-vance")
        portfolio_text = "\n".join(item["url"] for item in marcus["portfolio_images"])
        saved = self.client.post(
            "/admin/photographers/ph-marcus-vance/edit",
            data={
                "csrf_token": edit_csrf,
                "name": marcus["name"],
                "email": marcus["email"],
                "city": marcus["city"],
                "specialties": ", ".join(marcus["specialties"]),
                "session_rate": marcus["session_rate"],
                "session_duration_minutes": str(marcus["session_duration_minutes"]),
                "tagline": marcus["tagline"],
                "bio": marcus["bio"],
                "cover_image": marcus["cover_image"],
                "portfolio_urls": portfolio_text,
                "camera_model": "Leica SL3",
                "lens_1": "50mm f/1.4 Summilux",
                "lens_2": "90mm f/2 APO",
                "gear_note": "Updated kit for natural studio portraits.",
                "is_active": "on",
            },
            follow_redirects=True,
        )
        self.assertEqual(saved.status_code, 200)

        public_marcus = self.client.get("/photographers/ph-marcus-vance")
        self.assertEqual(public_marcus.status_code, 200)
        self.assertIn(b"Marcus Vance", public_marcus.data)
        self.assertIn(b"Photo via Wikimedia Commons (CC BY-SA 4.0)", public_marcus.data)

    def test_two_step_signup_rate_limit_and_missing_portrait_no_slots(self):
        store = self.app.extensions["store"]

        # 1. Two-step sign-up: Step 1 -> Step 2 -> Back preserves fields -> Create
        r1 = self.client.get("/register")
        csrf = self._get_csrf(r1.data)
        step2 = self.client.post(
            "/register",
            data={
                "csrf_token": csrf,
                "nav_action": "next",
                "full_name": "Meera Nair",
                "email": "meera.test@example.com",
                "phone": "+91 98111 44556",
                "city": "Chennai",
                "preferred_contact": "phone",
            },
        )
        self.assertEqual(step2.status_code, 200)
        self.assertIn(b"Review Your Details", step2.data)
        self.assertIn(b"Chennai", step2.data)

        back = self.client.post(
            "/register",
            data={
                "csrf_token": csrf,
                "nav_action": "back",
                "full_name": "Meera Nair",
                "email": "meera.test@example.com",
                "phone": "+91 98111 44556",
                "city": "Chennai",
                "preferred_contact": "phone",
            },
        )
        self.assertEqual(back.status_code, 200)
        self.assertIn(b"Meera Nair", back.data)
        self.assertIn(b"Chennai", back.data)

        created = self.client.post(
            "/register",
            data={
                "csrf_token": csrf,
                "nav_action": "create",
                "full_name": "Meera Nair",
                "email": "meera.test@example.com",
                "phone": "+91 98111 44556",
                "city": "Chennai",
                "preferred_contact": "phone",
                "password": "StrongPass123",
                "confirm_password": "StrongPass123",
            },
            follow_redirects=True,
        )
        self.assertEqual(created.status_code, 200)
        saved_user = store.get_user_by_email("meera.test@example.com")
        self.assertEqual(saved_user["city"], "Chennai")
        self.assertEqual(saved_user["preferred_contact"], "phone")

        # 2. Rate limiting on failed logins (5 failures -> 429)
        tc2 = self.app.test_client()
        login_page = tc2.get("/login")
        l_csrf = self._get_csrf(login_page.data)
        for _ in range(5):
            bad = tc2.post(
                "/login",
                data={
                    "csrf_token": l_csrf,
                    "email": "meera.test@example.com",
                    "password": "WrongPassword",
                },
            )
            self.assertEqual(bad.status_code, 401)
        blocked = tc2.post(
            "/login",
            data={
                "csrf_token": l_csrf,
                "email": "meera.test@example.com",
                "password": "StrongPass123",
            },
        )
        self.assertEqual(blocked.status_code, 429)

        # 3. Missing portrait avatar + 0 open slots keeps portfolio & public contact visible, hides booking action
        no_slots_prof = store.upsert_photographer(
            {
                "name": "Tara Iyer",
                "email": "tara.notify@example.com",
                "public_email": "tara.studio@example.com",
                "public_phone": "+91 98450 99001",
                "city": "Kochi",
                "tagline": "Quiet film portraits",
                "bio": "Shoots medium format film.",
                "specialties": ["Portraits"],
                "session_rate": "₹8,000 / session",
                "session_duration_minutes": 90,
                "cover_image": "",
                "portfolio_images": [
                    {"url": "/media/images/marcus-1.jpg", "caption": "Studio sample"}
                ],
                "camera_model": "Leica M11",
                "lenses": ["35mm f/1.4"],
                "gear_note": "Uses 35mm f/1.4 for candid portraits.",
                "is_active": True,
            }
        )
        prof_resp = self.client.get(f"/photographers/{no_slots_prof['photographer_id']}")
        self.assertEqual(prof_resp.status_code, 200)
        self.assertIn(b"photographer-avatar", prof_resp.data)
        self.assertIn(b"tara.studio@example.com", prof_resp.data)
        self.assertIn(b"No sessions currently available", prof_resp.data)
        self.assertNotIn(b"Select This Session", prof_resp.data)

        # 4. Directory filters: availability=available_now excludes Tara (0 slots)
        avail_dir = self.client.get("/explore?availability=available_now")
        self.assertEqual(avail_dir.status_code, 200)
        self.assertNotIn(b"Tara Iyer", avail_dir.data)
        self.assertIn(b"Samarth Mehta", avail_dir.data)
        self.assertIn(b"Nisha Kulkarni", avail_dir.data)

        # 5. Media route works and traversal is blocked
        with self.client.get("/media/images/aperture-c-logo.svg") as media_ok:
            self.assertEqual(media_ok.status_code, 200)
        self.assertEqual(self.client.get("/media/../app.py").status_code, 404)

        # 6. Raw client email is masked in logs
        log_path = os.path.join(self.logs_dir, "capturemoments.log")
        if os.path.exists(log_path):
            log_text = open(log_path, encoding="utf-8").read()
            self.assertNotIn("meera.test@example.com", log_text)


class CaptureMomentsAWSStubTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.local_db = os.path.join(self.tmp_dir.name, "stub.db")
        self.logs_dir = os.path.join(self.tmp_dir.name, "logs")

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_dynamodb_conditional_transaction_and_conflict(self):
        ddb_client = boto3.client("dynamodb", region_name="ap-south-1")
        stubber = Stubber(ddb_client)
        store = DynamoStore(client=ddb_client)

        # 1. get_photographer
        stubber.add_response(
            "get_item",
            {
                "Item": {
                    "photographer_id": {"S": "ph-ananya-rao"},
                    "name": {"S": "Ananya Rao"},
                    "email": {"S": "ananya@capturemoments.studio"},
                    "city": {"S": "Bengaluru"},
                    "tagline": {"S": "Editorial"},
                    "bio": {"S": "Bio"},
                    "specialties": {"L": [{"S": "Weddings"}]},
                    "session_rate": {"S": "₹12,500"},
                    "session_duration_minutes": {"N": "120"},
                    "cover_image": {"S": "/media/images/ananya-1.jpg"},
                    "portfolio_images": {"L": []},
                    "sns_subscription_status": {"S": "confirmed"},
                    "sns_subscription_arn": {"S": "arn:aws:sns:ap-south-1:111122223333:topic:sub1"},
                    "is_active": {"BOOL": True},
                    "created_at": {"S": "2026-12-17T00:00:00+00:00"},
                    "updated_at": {"S": "2026-12-17T00:00:00+00:00"},
                }
            },
        )
        # 2. get_slot -> available
        stubber.add_response(
            "get_item",
            {
                "Item": {
                    "photographer_id": {"S": "ph-ananya-rao"},
                    "slot_id": {"S": "2026-12-25_1000-1200"},
                    "slot_date": {"S": "2026-12-25"},
                    "start_time": {"S": "10:00"},
                    "end_time": {"S": "12:00"},
                    "status": {"S": "available"},
                }
            },
        )
        # 3. transact_write_items -> conditional check fails (race lost to another client!)
        stubber.add_client_error(
            "transact_write_items",
            service_error_code="TransactionCanceledException",
            service_message="Transaction cancelled due to conditional check failure",
        )
        # 4. get_slot after conflict -> reveals booked by OTHER client
        stubber.add_response(
            "get_item",
            {
                "Item": {
                    "photographer_id": {"S": "ph-ananya-rao"},
                    "slot_id": {"S": "2026-12-25_1000-1200"},
                    "slot_date": {"S": "2026-12-25"},
                    "start_time": {"S": "10:00"},
                    "end_time": {"S": "12:00"},
                    "status": {"S": "booked"},
                    "booked_by_email": {"S": "winner@example.com"},
                    "submission_token": {"S": "winner-tok"},
                    "booking_id": {"S": "b-winner"},
                }
            },
        )

        with stubber:
            with self.assertRaises(SlotTakenError):
                store.claim_slot_and_create_booking(
                    photographer_id="ph-ananya-rao",
                    slot_id="2026-12-25_1000-1200",
                    client_email="loser@example.com",
                    client_name="Loser Client",
                    client_phone="",
                    session_type="Weddings",
                    session_notes="",
                    submission_token="loser-tok",
                )

        # Now verify successful conditional transaction
        stubber2 = Stubber(ddb_client)
        stubber2.add_response(
            "get_item",
            {
                "Item": {
                    "photographer_id": {"S": "ph-ananya-rao"},
                    "name": {"S": "Ananya Rao"},
                    "email": {"S": "ananya@capturemoments.studio"},
                }
            },
        )
        stubber2.add_response(
            "get_item",
            {
                "Item": {
                    "photographer_id": {"S": "ph-ananya-rao"},
                    "slot_id": {"S": "2026-12-25_1400-1600"},
                    "slot_date": {"S": "2026-12-25"},
                    "start_time": {"S": "14:00"},
                    "end_time": {"S": "16:00"},
                    "status": {"S": "available"},
                }
            },
        )
        stubber2.add_response("transact_write_items", {})
        with stubber2:
            booking, existed = store.claim_slot_and_create_booking(
                photographer_id="ph-ananya-rao",
                slot_id="2026-12-25_1400-1600",
                client_email="winner@example.com",
                client_name="Winner Client",
                client_phone="",
                session_type="Weddings",
                session_notes="",
                submission_token="win-tok",
            )
            self.assertFalse(existed)
            self.assertEqual(booking["client_email"], "winner@example.com")

    def test_sns_subscription_filter_policy_failure_and_retry(self):
        local_store = LocalStore(self.local_db)
        seed_demo_data(local_store, is_local=False)
        local_store.create_user("client@example.com", "Neha Gupta", "hash", role="client")

        sns_client = boto3.client("sns", region_name="ap-south-1")
        cw_logs = boto3.client("logs", region_name="ap-south-1")
        cw_metrics = boto3.client("cloudwatch", region_name="ap-south-1")

        sns_stub = Stubber(sns_client)
        logs_stub = Stubber(cw_logs)
        cw_stub = Stubber(cw_metrics)

        topic_arn = "arn:aws:sns:ap-south-1:111122223333:CaptureMoments-BookingNotifications"

        reporter = CloudWatchReporter(
            logs_dir=self.app_logs if hasattr(self, "app_logs") else __import__("pathlib").Path(self.logs_dir),
            enabled=True,
            logs_client=cw_logs,
            cloudwatch_client=cw_metrics,
        )
        notifier = NotificationService(
            backend="sns",
            store=local_store,
            reporter=reporter,
            sns_topic_arn=topic_arn,
            sns_client=sns_client,
        )

        # 1. Subscribe email with FilterPolicy scoped ONLY to recipient_email
        sns_stub.add_response("list_subscriptions_by_topic", {"Subscriptions": []})
        sns_stub.add_response(
            "subscribe",
            {"SubscriptionArn": "PendingConfirmation"},
            {
                "TopicArn": topic_arn,
                "Protocol": "email",
                "Endpoint": "client@example.com",
                "Attributes": {
                    "FilterPolicy": json.dumps({"recipient_email": ["client@example.com"]}),
                    "FilterPolicyScope": "MessageAttributes",
                },
                "ReturnSubscriptionArn": True,
            },
        )
        with sns_stub:
            sub_res = notifier.subscribe_email("client@example.com", "client")
            self.assertEqual(sub_res["status"], "pending")

        # 2. Booking notification while client is PendingConfirmation -> fails cleanly, keeps booking, logs metric
        slot = local_store.list_slots("ph-ananya-rao", status="available")[0]
        booking, _ = local_store.claim_slot_and_create_booking(
            "ph-ananya-rao",
            slot["slot_id"],
            "client@example.com",
            "Neha Gupta",
            "",
            "Weddings",
            "",
            "tok-sns-1",
        )

        sns_stub2 = Stubber(sns_client)
        # Client is PendingConfirmation
        sns_stub2.add_response(
            "list_subscriptions_by_topic",
            {
                "Subscriptions": [
                    {
                        "Protocol": "email",
                        "Endpoint": "client@example.com",
                        "SubscriptionArn": "PendingConfirmation",
                    },
                    {
                        "Protocol": "email",
                        "Endpoint": "ananya.rao.notify@example.com",
                        "SubscriptionArn": f"{topic_arn}:sub-ananya",
                    },
                ]
            },
        )
        # Photographer is confirmed
        sns_stub2.add_response(
            "list_subscriptions_by_topic",
            {
                "Subscriptions": [
                    {
                        "Protocol": "email",
                        "Endpoint": "ananya.rao.notify@example.com",
                        "SubscriptionArn": f"{topic_arn}:sub-ananya",
                    }
                ]
            },
        )
        sns_stub2.add_response(
            "get_subscription_attributes",
            {
                "Attributes": {
                    "FilterPolicy": json.dumps({"recipient_email": ["ananya.rao.notify@example.com"]}),
                    "FilterPolicyScope": "MessageAttributes",
                }
            },
        )
        sns_stub2.add_response("publish", {"MessageId": "msg-photog-1"})

        logs_stub.add_response("create_log_group", {})
        logs_stub.add_response("create_log_stream", {})
        logs_stub.add_response("put_log_events", {})
        cw_stub.add_response("put_metric_data", {})

        with sns_stub2, logs_stub, cw_stub:
            dispatch1 = notifier.send_booking_notifications(booking)
            self.assertEqual(dispatch1["status"], "partial")
            saved = local_store.get_booking(booking["booking_id"])
            self.assertEqual(saved["status"], "confirmed")
            self.assertEqual(saved["notification_status"], "partial")

        # 3. Retry after client confirms subscription -> sends to both client and photographer
        sns_stub3 = Stubber(sns_client)
        subs_confirmed = [
            {
                "Protocol": "email",
                "Endpoint": "client@example.com",
                "SubscriptionArn": f"{topic_arn}:sub-client",
            },
            {
                "Protocol": "email",
                "Endpoint": "ananya.rao.notify@example.com",
                "SubscriptionArn": f"{topic_arn}:sub-ananya",
            },
        ]
        # Client check + attr + publish
        sns_stub3.add_response("list_subscriptions_by_topic", {"Subscriptions": subs_confirmed})
        sns_stub3.add_response(
            "get_subscription_attributes",
            {
                "Attributes": {
                    "FilterPolicy": json.dumps({"recipient_email": ["client@example.com"]}),
                    "FilterPolicyScope": "MessageAttributes",
                }
            },
        )
        sns_stub3.add_response("publish", {"MessageId": "msg-client-2"})
        # Photographer check + attr + publish
        sns_stub3.add_response("list_subscriptions_by_topic", {"Subscriptions": subs_confirmed})
        sns_stub3.add_response(
            "get_subscription_attributes",
            {
                "Attributes": {
                    "FilterPolicy": json.dumps({"recipient_email": ["ananya.rao.notify@example.com"]}),
                    "FilterPolicyScope": "MessageAttributes",
                }
            },
        )
        sns_stub3.add_response("publish", {"MessageId": "msg-photog-2"})

        logs_stub2 = Stubber(cw_logs)
        logs_stub2.add_response("put_log_events", {})
        with sns_stub3, logs_stub2:
            dispatch2 = notifier.send_booking_notifications(local_store.get_booking(booking["booking_id"]))
            self.assertEqual(dispatch2["status"], "sent")
            self.assertEqual(local_store.get_booking(booking["booking_id"])["notification_status"], "sent")


if __name__ == "__main__":
    unittest.main()
