# CaptureMoments — Complete Project Documentation
**SmartBridge AWS Certification Project**

---

## 1. Abstract
**CaptureMoments** is an AWS-backed photography session booking platform built with Python Flask, Jinja templates, HTML/CSS/JavaScript, and `boto3`. It replaces manual spreadsheet and phone-based scheduling with a centralized web application featuring an interactive optical-lens homepage, magazine-style photographer directory, dedicated photographer portfolios with camera-gear details, two-step client registration, an admin studio dashboard, and atomic double-booking prevention powered by Amazon DynamoDB transactions and Amazon SNS email notifications.

---

## 2. Problem Statement
Independent photography studios often coordinate bookings manually across phone calls and messages. This leads to:
- **Double bookings** when two clients request the same photographer and time slot concurrently.
- **Scattered availability** where clients cannot see open dates, camera craft, or session rates upfront.
- **Missed notifications** when confirmations are sent manually or lost.

---

## 3. Objectives & Scope
- Provide a responsive, photography-led website (`#790B13` deep burgundy & `#FFF0DC` warm ivory) usable on phones and laptops.
- Guarantee **zero double bookings** using atomic conditional transactions (`DynamoDB transact_write_items` in AWS mode; `BEGIN IMMEDIATE` transactions in local SQLite mode).
- Send targeted email alerts **only** to the booked client and selected photographer via Amazon SNS message filtering, while preserving bookings if an email fails and supporting safe retries.
- Enforce role-based access control, CSRF protection, login rate limiting, and salted adaptive password hashing.
- Support a zero-cost **Local Mode** on macOS and a production **AWS Mode** on Amazon EC2 with IAM and CloudWatch.

---

## 4. User Roles
1. **Visitor (Unauthenticated):** Browses the homepage lens showcase, filters the photographer directory, inspects portfolios, camera kits, public business contacts, and open dates.
2. **Client (Authenticated, `role="client"`):** Registers via the two-step flow (or signs in), reserves open slots, views booking references in **My Bookings** (strictly isolated to their own email), and checks/retries email alerts.
3. **Administrator (Authenticated, `role="admin"`):** Created via CLI (`flask --app app create-admin`). Manages photographer profiles, gear, public contacts, schedules (add/block/unblock/delete unbooked slots), and reservation filters.

---

## 5. System Architecture

```text
  [ Client / Admin Browser ]
              |  HTTPS (443) / HTTP (80)
              v
  [ Nginx Reverse Proxy ]  --->  /media/images/* (static media files)
              |  127.0.0.1:8000
              v
  [ Gunicorn + Flask (app.py) ]  <--- EC2 IAM Role (CaptureMomentsEC2Role)
     |             |             |
     | boto3       | boto3       | boto3
     v             v             v
[ DynamoDB ]   [ Amazon SNS ]  [ CloudWatch ]
 4 Tables      Topic + Email   Logs & Metrics
 + 3 GSIs      FilterPolicy    (/capturemoments/app)
```

---

## 6. Folder Structure & Key Routes

- **Root Backend:** `app.py` (Configuration, Security, CloudWatchReporter, LocalStore, DynamoStore, NotificationService, Seed/Migration, Routes, CLI).
- **Templates (`templates/`):** Flat directory with shared partials (`_styles.html`, `_lens_story_js.html`, `_profile_gallery_js.html`, `_card_reveal_js.html`, `_macros.html`) and all page templates (`base.html`, `index.html`, `photographers.html`, `photographer_profile.html`, `register.html`, `login.html`, `book_review.html`, `booking_confirmation.html`, `booking_taken.html`, `my_bookings.html`, `local_emails.html`, `error.html`, `admin_dashboard.html`, `admin_photographers.html`, `admin_photographer_form.html`, `admin_schedule.html`, `admin_reservations.html`).
- **Media (`media/`):** `media/images/` (portfolio & logo assets) and `media/uploads/` (admin uploads), served safely via `/media/<path:filename>` with path-traversal protection.

| Route | Method | Access | Purpose |
| --- | --- | --- | --- |
| `/` | GET | Public | 3-beat optical camera & lens homepage |
| `/photographers` | GET | Public | Magazine directory with specialty/availability/date filters |
| `/photographers/<id>` | GET | Public | Dedicated portfolio, Selected Work gallery, Camera & lenses, availability |
| `/register` | GET, POST | Public | 2-step client registration (always creates `client` role) |
| `/login` / `/logout` | GET, POST | Public / Auth | Sign-in (with rate limiting & show password) and sign-out |
| `/book/<pid>/<sid>` | GET, POST | Client/Admin | Review and atomically claim slot + create booking |
| `/bookings/<bid>` | GET | Owner/Admin | Booking confirmation & details |
| `/bookings/<bid>/retry-notification` | POST | Owner/Admin | Retry SNS/simulated email without duplicating booking |
| `/my-bookings` | GET | Client/Admin | Client's own reservations and SNS subscription status |
| `/admin`, `/admin/photographers*`, `/admin/schedule*`, `/admin/reservations` | GET, POST | Admin only | Studio management, slot controls, reservation filtering |
| `/media/<path:filename>` | GET | Public | Safe media serving from `media/` |
| `/health` | GET | Public | JSON health, mode, storage, notification & timezone status |

---

## 7. DynamoDB Database Design

All table names match `app.py` (`DYNAMODB_TABLE_PREFIX=CaptureMoments_`), `deploy/iam-policy.json`, and the AWS Console setup below:

1. **`CaptureMoments_Users`**
   - **Partition Key:** `email` (String)
   - **Attributes:** `user_id`, `full_name`, `phone`, `city`, `preferred_contact`, `password_hash`, `role`, `sns_subscription_status`, `sns_subscription_arn`, `created_at`
   - **Example:** `{"email": "anika@example.com", "full_name": "Anika Verma", "role": "client", "city": "Hyderabad"}`

2. **`CaptureMoments_Photographers`**
   - **Partition Key:** `photographer_id` (String)
   - **Attributes:** `name`, `email` (private SNS alert email), `public_email`, `public_phone`, `city`, `tagline`, `bio`, `specialties`, `session_rate`, `session_duration_minutes`, `cover_image`, `portfolio_images`, `camera_model`, `lenses`, `gear_note`, `is_active`
   - **Example:** `{"photographer_id": "ph-ananya-rao", "name": "Ananya Rao", "camera_model": "Canon EOS R6 Mark II"}`

3. **`CaptureMoments_Availability`**
   - **Partition Key:** `photographer_id` (String) | **Sort Key:** `slot_id` (String, e.g. `2026-12-20_0930-1130`)
   - **Why this key design:** Querying `photographer_id = :pid AND begins_with(slot_id, :date)` fetches a photographer's slots for any day or upcoming range in a single fast DynamoDB Query.
   - **Attributes:** `slot_date`, `start_time`, `end_time`, `status` (`available` | `blocked` | `booked`), `booking_id`, `booked_by_email`, `submission_token`, `notes`

4. **`CaptureMoments_Bookings`**
   - **Partition Key:** `booking_id` (String)
   - **Global Secondary Indexes (GSIs):**
     - `client_email-created_at-index` (PK: `client_email`, SK: `created_at`) → powers **My Bookings** scoped strictly to the signed-in client.
     - `slot_date-start_time-index` (PK: `slot_date`, SK: `start_time`) → powers admin date filtering.
     - `photographer_id-slot_date-index` (PK: `photographer_id`, SK: `slot_date`) → powers admin photographer filtering.

### Double-Booking Prevention & Idempotency
When confirming a reservation, `DynamoStore.claim_slot_and_create_booking` executes a single atomic **`transact_write_items`** call:
1. `Update` on `CaptureMoments_Availability` with `ConditionExpression="attribute_exists(slot_id) AND #status = :avail"`.
2. `Put` on `CaptureMoments_Bookings` with `ConditionExpression="attribute_not_exists(booking_id)"`.

If two clients submit simultaneously, DynamoDB serializes the conditional check: **exactly one** transaction succeeds, and the second raises `TransactionCanceledException` (returning HTTP `409` with the remaining open slots). A hidden `submission_token` ensures repeated clicks or network retries by the same client return the existing confirmation instead of creating a duplicate booking.

---

## 8. Security & Data Protection
- **Passwords:** Hashed with Werkzeug salted adaptive hashing (`scrypt` when OpenSSL supports it, or `pbkdf2:sha256:600000` on macOS LibreSSL), while keeping `check_password_hash` compatibility for existing stored hashes.
- **CSRF & Rate Limiting:** Every POST form verifies a session-bound HMAC-compared `csrf_token`. Failed logins are rate-limited (`5` attempts per `10` minutes per IP + email).
- **Privacy in Logs:** Client email addresses are masked (`ab***@example.com`) before logging; raw client phone numbers and passwords are never logged.
- **In Transit & At Rest:**
  - *In Transit:* `SESSION_COOKIE_SECURE=true` in production (`APP_ENV=production`) over HTTPS (Nginx + Certbot or AWS ALB).
  - *At Rest (AWS Verification Required):* DynamoDB encrypts tables at rest by default using AWS-owned KMS keys; EC2 EBS root volumes must be verified as **Encrypted: Yes** in the EC2 Console (or enabled via account EBS default encryption).

---

## 9. Step-by-Step AWS Console Deployment Guide

1. **Create DynamoDB Tables (Console → DynamoDB → Create table, On-demand capacity):**
   - `CaptureMoments_Users`: PK `email` (String)
   - `CaptureMoments_Photographers`: PK `photographer_id` (String)
   - `CaptureMoments_Availability`: PK `photographer_id` (String), SK `slot_id` (String)
   - `CaptureMoments_Bookings`: PK `booking_id` (String), plus the 3 GSIs listed in Section 7 (`ALL` projection).
   *(Or run `.venv/bin/flask --app app init-aws-tables` from EC2 if setup permissions are attached.)*

2. **Create SNS Topic (Console → Simple Notification Service → Topics → Create topic):**
   - Type: **Standard**, Name: `CaptureMoments-BookingNotifications`.
   - Copy the **Topic ARN**. Note: An SNS `Publish` response (`MessageId`) proves SNS accepted the message; actual inbox delivery requires the recipient to click **Confirm subscription** in the AWS confirmation email (tracked per user/photographer via `FilterPolicy={"recipient_email": [email]}`).

3. **Create Least-Privilege IAM Role (Console → IAM):**
   - Create policy `CaptureMomentsAppPolicy` from `deploy/iam-policy.json` (replace `REGION` and `ACCOUNT_ID`).
   - Create role `CaptureMomentsEC2Role` for **EC2**, attach `CaptureMomentsAppPolicy` and `CloudWatchAgentServerPolicy`.

4. **Launch EC2 & Deploy:**
   - Launch Amazon Linux 2023 (`t2.micro` / `t3.micro`), attach `CaptureMomentsEC2Role`, allow SSH (22 from My IP), HTTP (80), and HTTPS (443).
   - Clone your GitHub repo to `/opt/capturemoments`, create `.venv`, install `requirements.txt`, create `/opt/capturemoments/.env` (from `.env.example` with `APP_MODE=aws`, `APP_ENV=production`, `SNS_TOPIC_ARN`, and a generated `FLASK_SECRET_KEY`).
   - Run `.venv/bin/flask --app app seed-demo` and `.venv/bin/flask --app app create-admin`.
   - Install `deploy/capturemoments.service` (Gunicorn on `127.0.0.1:8000`) and `deploy/nginx-capturemoments.conf` (serving `/media/images/` and proxying `/` to Gunicorn), then configure HTTPS with Certbot or an ALB.

5. **CloudWatch Monitoring:**
   - Install `amazon-cloudwatch-agent` using `deploy/cloudwatch-agent-config.json`.
   - Inspect `/capturemoments/app` Log Group in CloudWatch Logs using filter `{ $.event = "booking_notification_failed" }` or `{ $.details.booking_id = "..." }` without exposing raw client PII.

6. **Cleanup (Avoid Unwanted Charges):**
   - Terminate the EC2 instance, delete the 4 DynamoDB tables, delete the SNS topic, delete `/capturemoments/app` log group, and delete `CaptureMomentsEC2Role` / `CaptureMomentsAppPolicy`.

---

## 10. Five-Minute College Demonstration Script
1. **Minute 1 — Opening & Lens Storytelling (`/`):** Show the burgundy/ivory header with the aperture-C logo, click **Try the shutter** to demonstrate the silent iris animation, then scroll slowly down to walk through Focus → Enter the lens → Photographer reveal and switch photographers with **Next**.
2. **Minute 2 — Magazine Directory & Portfolio (`/photographers`):** Filter by specialty (`Graduation` or `Weddings`), open **Ananya Rao**'s portfolio, show **Camera & lenses**, click thumbnails in **Selected work**, and open the full-size lightbox (navigate with arrow keys, close with `Esc`).
3. **Minute 3 — Two-Step Registration & Booking:** Click **Select This Session** on an open slot, register a new client across Step 1 and Step 2 (showing **Back** preserves details), confirm the reservation (`Reserving…` button state), and show the `CM-...` booking reference and **My Bookings**.
4. **Minute 4 — Double-Booking Prevention:** Open a second browser/incognito window as a second client, attempt to open the exact same slot URL, and show the `409` conflict screen offering the remaining open slots.
5. **Minute 5 — Admin Studio & Simulated/AWS Architecture:** Sign in as Admin (`/admin`), show the reservation in `/admin/reservations`, show the protected `Booked` slot in `/admin/schedule`, show `/local-emails` (explaining how Amazon SNS + DynamoDB `transact_write_items` + CloudWatch work in AWS Mode).

---

## 11. Testing, Limitations & AWS Verification Status
- **Verified Locally:** Automated `unittest` suite (`8/8` passing, including `threading.Barrier(2)` concurrency test, `botocore.stub.Stubber` DynamoDB/SNS/CloudWatch tests, 2-step signup, rate limiting, missing portrait/gear/slots fallbacks, and `/media/` security) plus live browser verification on macOS.
- **Limitations / Still Requires Live AWS Verification:** `aws` CLI is not installed on the local Mac and no billable AWS resources were created in your account. Live DynamoDB table creation, real SNS inbox delivery, EC2 HTTPS termination, EBS encryption-at-rest, and live CloudWatch ingestion must be verified once deployed in your AWS account.
