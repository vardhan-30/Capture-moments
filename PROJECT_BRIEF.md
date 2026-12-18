# CaptureMoments — Project Brief & Resume Checklist

**Project Type:** College SmartBridge AWS Certification Project  
**Goal:** Build **CaptureMoments**, an AWS-powered photographer booking website with a minimal brand entrance (`/`), a magazine-style directory (`/explore`), rich 3D portfolios with a genuine 360° camera/lens viewer, separate Customer and Photographer account flows, Admin Studio controls, and double-booking prevention.

---

## 1. Core Requirements

1. **Minimal Brand Entrance (`/`) & Explore Directory (`/explore`)**
   - `/` shows only 3 visible elements on `#790B13` with `#FFF0DC` typography: aperture-C logo, `CaptureMoments`, and one `Explore` button near the bottom center linking to `/explore`.
   - `/explore` is the main photography publication directory with search (name/city), specialty filter, availability filter, result count, reset button, and 12+ fictional photographers across Indian cities.

2. **Photographer 3D Portfolios (`/photographers/<id>`)**
   - Opening portrait (or camera-specific SVG avatar if missing), bio, experience, specialties, session rate (`₹`), duration, and `Check availability`.
   - **Latest Shoot** (most recent by shoot date) and **Career Highlight / Best Shoot** (explicitly chosen with reason; deduplicated if same as Latest Shoot).
   - **Selected Work** gallery with desktop 3D pointer tilt, full-size lightbox, arrow-key & Escape support, and mobile swipe.
   - **Equipment** section with separate camera body and lens selectors and a genuine 360° interactive 3D viewer (labeled as representative illustration) plus still-image fallback where 3D assets are absent.
   - Public business email/phone kept separate from private sign-in/notification emails.

3. **Four Account Flows & Photographer Studio**
   - Clear entry points (`/accounts`) for **Customer sign-up**, **Customer sign-in**, **Photographer registration**, and **Photographer sign-in** (quiet forms, no camera/lens animations).
   - Customers manage their profile (`/account/profile`) and view only their own bookings (`/my-bookings`).
   - Photographers manage their own bio, portrait, equipment, shoots, career highlight, availability, reservations, and publish status in `/studio` (strictly scoped to their own `photographer_id`).

4. **Admin, Security & AWS Integration**
   - Single root-level `app.py`, flat `templates/` with CSS/JS partials, `media/` served via `/media/<path:filename>`, and no `static/` folder.
   - Salted adaptive password hashing, CSRF protection, login rate limiting, masked PII in logs, DynamoDB conditional `transact_write_items`, Amazon SNS per-recipient notifications, EC2/IAM/CloudWatch configs.

---

## 2. Implementation & Verification Checklist

### Completed
- [x] Consolidated `app.py`, flat `templates/` with inline `<style>` / `<script>` partials, and `media/` serving without `static/`.
- [x] Minimal `/` brand entrance (logo, `CaptureMoments`, `Explore` button only).
- [x] `/explore` magazine directory with 12+ fictional demo photographers, search, specialty & availability filters, result count, and reset.
- [x] Photographer 3D portfolio: Latest Shoot, Career Highlight (with deduplication), Selected Work 3D gallery, genuine 360° camera/lens viewer, missing-portrait avatar, and no-slots fallback.
- [x] Four account flows (Customer sign-up/in, Photographer sign-up/in), Customer profile, and Photographer Studio (`/studio`) with ownership enforcement.
- [x] Updated `README.md`, `PROJECT_DOCUMENTATION.md`, and automated + live browser tests.

### Blocked / Requires User AWS Account
- [ ] Live AWS verification (DynamoDB table creation & conditional writes, real SNS email confirmation & delivery, EC2 IAM role attachment, HTTPS certificate, EBS/KMS encryption-at-rest verification, and CloudWatch log/metric ingestion in your AWS account).

## Targeted Upgrade (Ink Navy & Pearl White + 168-Hour Rule)
- **Theme:** Ink Navy `#141B2D` and Pearl White `#F4F1EA` across all templates and shared CSS variables.
- **Homepage (`/`):** 3-element entrance with a 2–3s 3D aperture-C logo intro (once per browser session, `prefers-reduced-motion` respected, `Explore` immediately usable).
- **168-Hour (7-Day) Cutoff:** Customers can confirm bookings only when session start is `>= 168 hours` after current IST time (`is_slot_bookable` enforced in calendar, slot listings, and `POST /book/...`).
- **Kit Selection:** Customers choose an available camera/kit on the portfolio; selection is saved with the reservation and shown in `My Bookings` and `My Studio`.
