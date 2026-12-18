"""
CaptureMoments — AWS-Powered Photographer Booking System
Consolidated Flask application backend (Configuration, Security, Observability,
Storage, Notifications, Demo Seed/Migration, Routes, Admin Studio, and CLI).
"""

from collections import defaultdict, deque
from datetime import date, datetime, timedelta, timezone
from functools import wraps
import hashlib
import hmac
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import secrets
import sqlite3
from threading import Lock
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse
import uuid

import boto3
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.exceptions import BotoCoreError, ClientError
import click
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

# =============================================================================
# 1. CONFIGURATION
# =============================================================================

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _load_or_create_local_secret(data_dir: Path) -> str:
    """Persist a random secret key locally so sessions survive dev restarts."""
    secret_file = data_dir / ".local_secret_key"
    data_dir.mkdir(parents=True, exist_ok=True)
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_hex(32)
    secret_file.write_text(generated, encoding="utf-8")
    return generated


class Config:
    """Central application configuration for local and AWS modes."""

    BASE_DIR = BASE_DIR
    DATA_DIR = Path(os.environ.get("DATA_DIR", BASE_DIR / "data"))
    LOGS_DIR = Path(os.environ.get("LOGS_DIR", BASE_DIR / "logs"))
    MEDIA_DIR = Path(os.environ.get("MEDIA_DIR", BASE_DIR / "media"))
    UPLOAD_DIR = Path(os.environ.get("UPLOAD_DIR", MEDIA_DIR / "uploads"))

    APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()
    APP_MODE = os.environ.get("APP_MODE", "local").strip().lower()
    STUDIO_TIMEZONE = os.environ.get("STUDIO_TIMEZONE", "IST (UTC+05:30)").strip()
    IST_TZ = timezone(timedelta(hours=5, minutes=30))
    BOOKING_CUTOFF_HOURS = 168

    STORAGE_BACKEND = os.environ.get(
        "STORAGE_BACKEND",
        "dynamodb" if APP_MODE == "aws" else "local",
    ).strip().lower()

    NOTIFICATION_BACKEND = os.environ.get(
        "NOTIFICATION_BACKEND",
        "sns" if APP_MODE == "aws" else "local",
    ).strip().lower()

    LOCAL_DB_PATH = os.environ.get(
        "LOCAL_DB_PATH",
        str(DATA_DIR / "capturemoments.db"),
    )

    AWS_REGION = os.environ.get("AWS_REGION", "ap-south-1").strip()
    DYNAMODB_TABLE_PREFIX = os.environ.get("DYNAMODB_TABLE_PREFIX", "CaptureMoments_").strip()
    DYNAMODB_ENDPOINT_URL = os.environ.get("DYNAMODB_ENDPOINT_URL", "").strip() or None

    SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "").strip()
    CLOUDWATCH_ENABLED = os.environ.get(
        "CLOUDWATCH_ENABLED",
        "true" if APP_MODE == "aws" else "false",
    ).strip().lower() in ("1", "true", "yes")
    CLOUDWATCH_LOG_GROUP = os.environ.get("CLOUDWATCH_LOG_GROUP", "/capturemoments/app").strip()
    CLOUDWATCH_LOG_STREAM = os.environ.get("CLOUDWATCH_LOG_STREAM", "flask-web").strip()
    CLOUDWATCH_NAMESPACE = os.environ.get("CLOUDWATCH_NAMESPACE", "CaptureMoments").strip()

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get(
        "SESSION_COOKIE_SECURE",
        "true" if APP_ENV == "production" else "false",
    ).strip().lower() in ("1", "true", "yes")

    MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 5 MB image uploads max

    @classmethod
    def get_secret_key(cls) -> str:
        env_secret = os.environ.get("FLASK_SECRET_KEY", "").strip()
        if env_secret:
            return env_secret
        if cls.APP_ENV == "production":
            raise RuntimeError(
                "FLASK_SECRET_KEY must be set in the environment when APP_ENV=production."
            )
        return _load_or_create_local_secret(cls.DATA_DIR)


# =============================================================================
# 2. SECURITY & AUTHENTICATION HELPERS
# =============================================================================

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}


def hash_password(password: str) -> str:
    """Hash a plaintext password using salted adaptive scrypt (or PBKDF2-SHA256 600k)."""
    method = "scrypt" if hasattr(hashlib, "scrypt") else "pbkdf2:sha256:600000"
    return generate_password_hash(password, method=method)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against a stored Werkzeug hash."""
    if not password_hash or not password:
        return False
    return check_password_hash(password_hash, password)


def normalize_email(email: str) -> str:
    """Normalize an email address for consistent keys and lookups."""
    return (email or "").strip().lower()


def mask_email(email: str) -> str:
    """Return a privacy-safe masked email for logs (never log raw client PII)."""
    clean = normalize_email(email)
    if "@" not in clean:
        return "***"
    local, domain = clean.split("@", 1)
    prefix = local[:2] if len(local) > 2 else local[:1]
    return f"{prefix}***@{domain}"


def is_valid_email(email: str) -> bool:
    """Check basic email syntax."""
    return bool(EMAIL_RE.match(normalize_email(email)))


def parse_date_str(value: str) -> date:
    """Parse YYYY-MM-DD into a date object or raise ValueError."""
    return datetime.strptime((value or "").strip(), "%Y-%m-%d").date()


def now_ist() -> datetime:
    """Return the current timezone-aware datetime in IST (UTC+05:30)."""
    return datetime.now(Config.IST_TZ)


def slot_start_ist(slot_date: str, start_time: str) -> datetime:
    """Parse a slot's date and start_time into a timezone-aware IST datetime."""
    dt = datetime.strptime(f"{slot_date.strip()} {start_time.strip()}", "%Y-%m-%d %H:%M")
    return dt.replace(tzinfo=Config.IST_TZ)


def is_slot_bookable(slot: Dict[str, Any], current_time: Optional[datetime] = None) -> bool:
    """Return True iff the slot is available and starts >= 168 hours from current_time."""
    if not slot or slot.get("status") != "available":
        return False
    ref = current_time or now_ist()
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=Config.IST_TZ)
    try:
        start_dt = slot_start_ist(slot["slot_date"], slot["start_time"])
    except (KeyError, ValueError):
        return False
    return start_dt >= ref + timedelta(hours=Config.BOOKING_CUTOFF_HOURS)


def parse_time_str(value: str) -> str:
    """Validate HH:MM 24-hour time and return normalized HH:MM string."""
    parsed = datetime.strptime((value or "").strip(), "%H:%M")
    return parsed.strftime("%H:%M")


def times_overlap(start_a: str, end_a: str, start_b: str, end_b: str) -> bool:
    """Return True if two [start, end) HH:MM ranges overlap."""
    return start_a < end_b and start_b < end_a


def is_allowed_image_filename(filename: str) -> bool:
    """Return True if the filename has an allowed image extension."""
    if not filename or "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_IMAGE_EXTENSIONS


def safe_next_url(target: str, fallback: str = "/") -> str:
    """Allow only local relative redirect paths to avoid open redirects."""
    if not target:
        return fallback
    candidate = target.strip()
    parsed = urlparse(candidate)
    if parsed.scheme or parsed.netloc:
        return fallback
    if not candidate.startswith("/") or candidate.startswith("//"):
        return fallback
    return candidate


def get_csrf_token() -> str:
    """Return the session's CSRF token, creating one if needed."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf() -> None:
    """Verify the CSRF token on state-changing POST requests."""
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return
    expected = session.get("_csrf_token", "")
    submitted = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token")
        or ""
    )
    if not expected or not submitted or not hmac.compare_digest(expected, submitted):
        abort(400, description="Security check failed (invalid or missing CSRF token). Please refresh and try again.")


class LoginRateLimiter:
    """In-memory sliding-window rate limiter for failed login attempts."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 600):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: Dict[str, deque] = defaultdict(deque)
        self._lock = Lock()

    def _prune(self, key: str, now: float) -> deque:
        dq = self._attempts[key]
        cutoff = now - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        return dq

    def is_blocked(self, key: str) -> int:
        """Return remaining lockout seconds if blocked, else 0."""
        now = time.monotonic()
        with self._lock:
            dq = self._prune(key, now)
            if len(dq) >= self.max_attempts:
                return int(max(1, (dq[0] + self.window_seconds) - now))
        return 0

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            dq = self._prune(key, now)
            dq.append(now)

    def clear(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)


def login_required(view):
    """Require an authenticated user (client or admin)."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("current_user") is None:
            flash("Please sign in to continue.", "info")
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    """Require an authenticated admin account."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        user = g.get("current_user")
        if user is None:
            flash("Please sign in with your admin account.", "info")
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        if user.get("role") != "admin":
            abort(403, description="Admin access is required for this section.")
        return view(*args, **kwargs)

    return wrapped


def photographer_required(view):
    """Require an authenticated photographer account linked to a photographer profile."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        user = g.get("current_user")
        if user is None:
            flash("Please sign in with your photographer account.", "info")
            return redirect(url_for("login_photographer", next=request.full_path.rstrip("?")))
        if user.get("role") != "photographer" or not user.get("photographer_id"):
            abort(403, description="Photographer studio access is required for this page.")
        return view(*args, **kwargs)

    return wrapped


# =============================================================================
# 3. OBSERVABILITY (CLOUDWATCH LOGS & METRICS)
# =============================================================================


class CloudWatchReporter:
    """Logs locally and ships structured events/metrics to Amazon CloudWatch when enabled."""

    def __init__(
        self,
        logs_dir: Path,
        enabled: bool = False,
        aws_region: str = "ap-south-1",
        log_group: str = "/capturemoments/app",
        log_stream: str = "flask-web",
        namespace: str = "CaptureMoments",
        logs_client=None,
        cloudwatch_client=None,
    ):
        self.enabled = enabled
        self.aws_region = aws_region
        self.log_group = log_group
        self.log_stream = log_stream
        self.namespace = namespace
        self._logs_client = logs_client
        self._cw_client = cloudwatch_client
        self._stream_initialized = False

        logs_dir.mkdir(parents=True, exist_ok=True)
        self.logger = logging.getLogger("capturemoments")
        self.logger.setLevel(logging.INFO)
        if not self.logger.handlers:
            formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
            file_handler = RotatingFileHandler(
                logs_dir / "capturemoments.log",
                maxBytes=1_000_000,
                backupCount=3,
                encoding="utf-8",
            )
            file_handler.setFormatter(formatter)
            stream_handler = logging.StreamHandler()
            stream_handler.setFormatter(formatter)
            self.logger.addHandler(file_handler)
            self.logger.addHandler(stream_handler)

    def _get_logs_client(self):
        if self._logs_client is None:
            self._logs_client = boto3.client("logs", region_name=self.aws_region)
        return self._logs_client

    def _get_cw_client(self):
        if self._cw_client is None:
            self._cw_client = boto3.client("cloudwatch", region_name=self.aws_region)
        return self._cw_client

    def _ensure_log_stream(self) -> None:
        if self._stream_initialized:
            return
        client = self._get_logs_client()
        try:
            client.create_log_group(logGroupName=self.log_group)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceAlreadyExistsException":
                raise
        try:
            client.create_log_stream(
                logGroupName=self.log_group,
                logStreamName=self.log_stream,
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceAlreadyExistsException":
                raise
        self._stream_initialized = True

    def log_event(
        self,
        level: str,
        event_name: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        payload = {
            "event": event_name,
            "message": message,
            "details": details or {},
        }
        serialized = json.dumps(payload, default=str)
        log_fn = getattr(self.logger, level.lower(), self.logger.info)
        log_fn("%s", serialized)

        if not self.enabled:
            return

        try:
            self._ensure_log_stream()
            client = self._get_logs_client()
            client.put_log_events(
                logGroupName=self.log_group,
                logStreamName=self.log_stream,
                logEvents=[
                    {
                        "timestamp": int(time.time() * 1000),
                        "message": serialized,
                    }
                ],
            )
        except (ClientError, BotoCoreError) as exc:
            self.logger.warning("CloudWatch Logs send failed (non-fatal): %s", exc)

    def record_metric(
        self,
        metric_name: str,
        value: float = 1.0,
        unit: str = "Count",
    ) -> None:
        if not self.enabled:
            return

        try:
            client = self._get_cw_client()
            client.put_metric_data(
                Namespace=self.namespace,
                MetricData=[
                    {
                        "MetricName": metric_name,
                        "Value": float(value),
                        "Unit": unit,
                    }
                ],
            )
        except (ClientError, BotoCoreError) as exc:
            self.logger.warning("CloudWatch metric send failed (non-fatal): %s", exc)


# =============================================================================
# 4. STORAGE LAYER (LOCAL SQLITE & AMAZON DYNAMODB)
# =============================================================================


class StoreError(Exception):
    """Base error for persistence operations."""


class DuplicateEmailError(StoreError):
    """Raised when registering an email that already exists."""


class SlotNotFoundError(StoreError):
    """Raised when a photographer or slot cannot be found."""


class SlotTakenError(StoreError):
    """Raised when a time slot was already booked or blocked."""


class SlotOverlapError(StoreError):
    """Raised when an admin tries to add an overlapping time slot."""


class SlotProtectedError(StoreError):
    """Raised when attempting to edit, block, or delete a booked slot."""


class ValidationError(StoreError):
    """Raised on invalid input data."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _make_booking_ref(slot_date: str) -> str:
    compact_date = slot_date.replace("-", "")
    suffix = secrets.token_hex(2).upper()
    return f"CM-{compact_date}-{suffix}"


def _make_slot_id(slot_date: str, start_time: str, end_time: str) -> str:
    return f"{slot_date}_{start_time.replace(':', '')}-{end_time.replace(':', '')}"


def _validate_slot_inputs(
    slot_date: str, start_time: str, end_time: str, status: str
) -> Tuple[str, str, str, str]:
    try:
        parsed_date = parse_date_str(slot_date)
        norm_start = parse_time_str(start_time)
        norm_end = parse_time_str(end_time)
    except ValueError as exc:
        raise ValidationError(
            "Please provide a valid date (YYYY-MM-DD) and 24-hour start/end times."
        ) from exc

    if norm_end <= norm_start:
        raise ValidationError("End time must be later than start time.")
    if status not in ("available", "blocked"):
        raise ValidationError("Initial slot status must be 'available' or 'blocked'.")
    return parsed_date.strftime("%Y-%m-%d"), norm_start, norm_end, status


class LocalStore:
    """SQLite-backed persistent store with atomic transactions for local Mac testing."""

    backend_name = "local_sqlite"

    def __init__(self, db_path: str):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 10000")
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    email TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL UNIQUE,
                    full_name TEXT NOT NULL,
                    phone TEXT NOT NULL DEFAULT '',
                    city TEXT NOT NULL DEFAULT '',
                    preferred_contact TEXT NOT NULL DEFAULT 'email',
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'client',
                    photographer_id TEXT NOT NULL DEFAULT '',
                    sns_subscription_status TEXT NOT NULL DEFAULT 'local_pending',
                    sns_subscription_arn TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS photographers (
                    photographer_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    public_email TEXT NOT NULL DEFAULT '',
                    public_phone TEXT NOT NULL DEFAULT '',
                    owner_email TEXT NOT NULL DEFAULT '',
                    city TEXT NOT NULL,
                    tagline TEXT NOT NULL,
                    bio TEXT NOT NULL,
                    experience_years INTEGER NOT NULL DEFAULT 5,
                    specialties_json TEXT NOT NULL,
                    session_rate TEXT NOT NULL,
                    session_duration_minutes INTEGER NOT NULL DEFAULT 90,
                    cover_image TEXT NOT NULL,
                    portfolio_images_json TEXT NOT NULL,
                    shoots_json TEXT NOT NULL DEFAULT '[]',
                    career_highlight_shoot_id TEXT NOT NULL DEFAULT '',
                    career_highlight_reason TEXT NOT NULL DEFAULT '',
                    camera_model TEXT NOT NULL DEFAULT '',
                    lenses_json TEXT NOT NULL DEFAULT '[]',
                    gear_note TEXT NOT NULL DEFAULT '',
                    equipment_json TEXT NOT NULL DEFAULT '[]',
                    sns_subscription_status TEXT NOT NULL DEFAULT 'local_confirmed',
                    sns_subscription_arn TEXT NOT NULL DEFAULT '',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS availability (
                    photographer_id TEXT NOT NULL,
                    slot_id TEXT NOT NULL,
                    slot_date TEXT NOT NULL,
                    start_time TEXT NOT NULL,
                    end_time TEXT NOT NULL,
                    status TEXT NOT NULL,
                    booking_id TEXT NOT NULL DEFAULT '',
                    booked_by_email TEXT NOT NULL DEFAULT '',
                    submission_token TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (photographer_id, slot_id),
                    FOREIGN KEY (photographer_id) REFERENCES photographers(photographer_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_avail_date
                    ON availability (photographer_id, slot_date, start_time);

                CREATE TABLE IF NOT EXISTS bookings (
                    booking_id TEXT PRIMARY KEY,
                    booking_ref TEXT NOT NULL UNIQUE,
                    submission_token TEXT NOT NULL,
                    client_email TEXT NOT NULL,
                    client_name TEXT NOT NULL,
                    client_phone TEXT NOT NULL DEFAULT '',
                    photographer_id TEXT NOT NULL,
                    photographer_name TEXT NOT NULL,
                    photographer_email TEXT NOT NULL,
                    slot_id TEXT NOT NULL,
                    slot_date TEXT NOT NULL,
                    start_time TEXT NOT NULL,
                    end_time TEXT NOT NULL,
                    session_type TEXT NOT NULL DEFAULT '',
                    session_notes TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'confirmed',
                    notification_status TEXT NOT NULL DEFAULT 'pending',
                    notification_log TEXT NOT NULL DEFAULT '{}',
                    notification_attempts INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_bookings_client
                    ON bookings (client_email, slot_date);

                CREATE INDEX IF NOT EXISTS idx_bookings_date
                    ON bookings (slot_date, start_time);

                CREATE INDEX IF NOT EXISTS idx_bookings_photographer
                    ON bookings (photographer_id, slot_date);

                CREATE TABLE IF NOT EXISTS local_emails (
                    email_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recipient_email TEXT NOT NULL,
                    recipient_role TEXT NOT NULL,
                    email_kind TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    booking_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS reviews (
                    review_id TEXT PRIMARY KEY,
                    booking_id TEXT NOT NULL UNIQUE,
                    photographer_id TEXT NOT NULL,
                    client_email TEXT NOT NULL,
                    client_name TEXT NOT NULL,
                    rating INTEGER NOT NULL,
                    comment TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_reviews_photographer
                    ON reviews (photographer_id, created_at);
                """
            )
            existing_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(photographers)").fetchall()
            }
            if "camera_model" not in existing_cols:
                conn.execute(
                    "ALTER TABLE photographers ADD COLUMN camera_model TEXT NOT NULL DEFAULT ''"
                )
            if "lenses_json" not in existing_cols:
                conn.execute(
                    "ALTER TABLE photographers ADD COLUMN lenses_json TEXT NOT NULL DEFAULT '[]'"
                )
            if "gear_note" not in existing_cols:
                conn.execute(
                    "ALTER TABLE photographers ADD COLUMN gear_note TEXT NOT NULL DEFAULT ''"
                )
            if "public_email" not in existing_cols:
                conn.execute(
                    "ALTER TABLE photographers ADD COLUMN public_email TEXT NOT NULL DEFAULT ''"
                )
            if "public_phone" not in existing_cols:
                conn.execute(
                    "ALTER TABLE photographers ADD COLUMN public_phone TEXT NOT NULL DEFAULT ''"
                )
            if "owner_email" not in existing_cols:
                conn.execute(
                    "ALTER TABLE photographers ADD COLUMN owner_email TEXT NOT NULL DEFAULT ''"
                )
            if "experience_years" not in existing_cols:
                conn.execute(
                    "ALTER TABLE photographers ADD COLUMN experience_years INTEGER NOT NULL DEFAULT 5"
                )
            if "shoots_json" not in existing_cols:
                conn.execute(
                    "ALTER TABLE photographers ADD COLUMN shoots_json TEXT NOT NULL DEFAULT '[]'"
                )
            if "career_highlight_shoot_id" not in existing_cols:
                conn.execute(
                    "ALTER TABLE photographers ADD COLUMN career_highlight_shoot_id TEXT NOT NULL DEFAULT ''"
                )
            if "career_highlight_reason" not in existing_cols:
                conn.execute(
                    "ALTER TABLE photographers ADD COLUMN career_highlight_reason TEXT NOT NULL DEFAULT ''"
                )
            if "equipment_json" not in existing_cols:
                conn.execute(
                    "ALTER TABLE photographers ADD COLUMN equipment_json TEXT NOT NULL DEFAULT '[]'"
                )

            existing_user_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(users)").fetchall()
            }
            if "city" not in existing_user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN city TEXT NOT NULL DEFAULT ''")
            if "preferred_contact" not in existing_user_cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN preferred_contact TEXT NOT NULL DEFAULT 'email'"
                )
            if "photographer_id" not in existing_user_cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN photographer_id TEXT NOT NULL DEFAULT ''"
                )
        finally:
            conn.close()

    @staticmethod
    def _row_to_photographer(row: sqlite3.Row) -> Dict[str, Any]:
        keys = set(row.keys())

        def _load_json(col: str, default):
            raw = row[col] if col in keys else None
            if not raw:
                return default
            try:
                return json.loads(raw)
            except (TypeError, ValueError):
                return default

        lenses = _load_json("lenses_json", [])
        portfolio = _load_json("portfolio_images_json", [])
        shoots = _load_json("shoots_json", [])
        equipment = _load_json("equipment_json", [])
        return {
            "photographer_id": row["photographer_id"],
            "name": row["name"],
            "email": row["email"],
            "public_email": (row["public_email"] if "public_email" in keys else "") or "",
            "public_phone": (row["public_phone"] if "public_phone" in keys else "") or "",
            "owner_email": (row["owner_email"] if "owner_email" in keys else "") or "",
            "city": row["city"],
            "tagline": row["tagline"],
            "bio": row["bio"],
            "experience_years": int((row["experience_years"] if "experience_years" in keys else 5) or 5),
            "specialties": json.loads(row["specialties_json"]),
            "session_rate": row["session_rate"],
            "session_duration_minutes": int(row["session_duration_minutes"]),
            "cover_image": row["cover_image"],
            "portfolio_images": portfolio,
            "shoots": shoots if isinstance(shoots, list) else [],
            "career_highlight_shoot_id": (row["career_highlight_shoot_id"] if "career_highlight_shoot_id" in keys else "") or "",
            "career_highlight_reason": (row["career_highlight_reason"] if "career_highlight_reason" in keys else "") or "",
            "camera_model": (row["camera_model"] if "camera_model" in keys else "") or "",
            "lenses": [str(item).strip() for item in lenses if str(item).strip()],
            "gear_note": (row["gear_note"] if "gear_note" in keys else "") or "",
            "equipment": equipment if isinstance(equipment, list) else [],
            "sns_subscription_status": row["sns_subscription_status"],
            "sns_subscription_arn": row["sns_subscription_arn"],
            "is_active": bool(row["is_active"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_user(
        self,
        email: str,
        full_name: str,
        password_hash: str,
        role: str = "client",
        phone: str = "",
        city: str = "",
        preferred_contact: str = "email",
        photographer_id: str = "",
    ) -> Dict[str, Any]:
        clean_email = normalize_email(email)
        if not clean_email or not full_name.strip():
            raise ValidationError("Name and email are required.")
        if role not in ("client", "photographer", "admin"):
            raise ValidationError("Invalid account role.")
        pref = (preferred_contact or "email").strip().lower()
        if pref not in ("email", "phone"):
            pref = "email"
        user = {
            "email": clean_email,
            "user_id": str(uuid.uuid4()),
            "full_name": full_name.strip(),
            "phone": (phone or "").strip(),
            "city": (city or "").strip(),
            "preferred_contact": pref,
            "password_hash": password_hash,
            "role": role,
            "photographer_id": (photographer_id or "").strip(),
            "sns_subscription_status": "local_pending",
            "sns_subscription_arn": "",
            "created_at": _utc_now_iso(),
        }
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO users (
                    email, user_id, full_name, phone, city, preferred_contact, password_hash, role,
                    photographer_id, sns_subscription_status, sns_subscription_arn, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user["email"],
                    user["user_id"],
                    user["full_name"],
                    user["phone"],
                    user["city"],
                    user["preferred_contact"],
                    user["password_hash"],
                    user["role"],
                    user["photographer_id"],
                    user["sns_subscription_status"],
                    user["sns_subscription_arn"],
                    user["created_at"],
                ),
            )
            conn.execute("COMMIT")
            return user
        except sqlite3.IntegrityError as exc:
            conn.execute("ROLLBACK")
            raise DuplicateEmailError("An account with this email already exists.") from exc
        finally:
            conn.close()

    def update_user_profile(
        self,
        email: str,
        full_name: str,
        phone: str = "",
        city: str = "",
        preferred_contact: str = "email",
    ) -> Optional[Dict[str, Any]]:
        clean_email = normalize_email(email)
        pref = (preferred_contact or "email").strip().lower()
        if pref not in ("email", "phone"):
            pref = "email"
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE users
                SET full_name = ?, phone = ?, city = ?, preferred_contact = ?
                WHERE email = ?
                """,
                (full_name.strip(), (phone or "").strip(), (city or "").strip(), pref, clean_email),
            )
            row = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
            conn.execute("COMMIT")
            return dict(row) if row else None
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        clean_email = normalize_email(email)
        if not clean_email:
            return None
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def update_recipient_subscription(
        self,
        email: str,
        role: str,
        status: str,
        subscription_arn: str,
    ) -> None:
        clean_email = normalize_email(email)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE users
                SET sns_subscription_status = ?, sns_subscription_arn = ?
                WHERE email = ?
                """,
                (status, subscription_arn, clean_email),
            )
            conn.execute(
                """
                UPDATE photographers
                SET sns_subscription_status = ?, sns_subscription_arn = ?, updated_at = ?
                WHERE LOWER(email) = ?
                """,
                (status, subscription_arn, _utc_now_iso(), clean_email),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def list_photographers(self, active_only: bool = True) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            if active_only:
                rows = conn.execute(
                    "SELECT * FROM photographers WHERE is_active = 1 ORDER BY name ASC"
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM photographers ORDER BY name ASC").fetchall()
            return [self._row_to_photographer(r) for r in rows]
        finally:
            conn.close()

    def get_photographer(self, photographer_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM photographers WHERE photographer_id = ?",
                (photographer_id,),
            ).fetchone()
            return self._row_to_photographer(row) if row else None
        finally:
            conn.close()

    def upsert_photographer(self, data: Dict[str, Any]) -> Dict[str, Any]:
        now = _utc_now_iso()
        photographer_id = (data.get("photographer_id") or "").strip()
        if not photographer_id:
            slug = "".join(ch if ch.isalnum() else "-" for ch in data["name"].lower()).strip("-")
            slug = "-".join(part for part in slug.split("-") if part)[:32]
            photographer_id = f"ph-{slug}-{secrets.token_hex(2)}"

        existing = self.get_photographer(photographer_id)
        created_at = existing["created_at"] if existing else now
        sns_status = data.get(
            "sns_subscription_status",
            existing["sns_subscription_status"] if existing else "local_confirmed",
        )
        sns_arn = data.get(
            "sns_subscription_arn",
            existing["sns_subscription_arn"] if existing else "",
        )

        record = {
            "photographer_id": photographer_id,
            "name": data["name"].strip(),
            "email": normalize_email(data["email"]),
            "public_email": (
                normalize_email(data["public_email"])
                if "public_email" in data and data["public_email"]
                else (
                    ""
                    if "public_email" in data
                    else (existing.get("public_email", "") if existing else "")
                )
            ),
            "public_phone": (
                data["public_phone"].strip()
                if "public_phone" in data
                else (existing.get("public_phone", "") if existing else "")
            ),
            "owner_email": (
                normalize_email(data["owner_email"])
                if "owner_email" in data and data["owner_email"]
                else (existing.get("owner_email", "") if existing else "")
            ),
            "city": data["city"].strip(),
            "tagline": data["tagline"].strip(),
            "bio": data["bio"].strip(),
            "experience_years": int(
                data.get("experience_years")
                if "experience_years" in data and data.get("experience_years") is not None
                else (existing.get("experience_years", 5) if existing else 5)
            ),
            "specialties": list(data["specialties"]),
            "session_rate": data["session_rate"].strip(),
            "session_duration_minutes": int(data.get("session_duration_minutes") or 90),
            "cover_image": data["cover_image"].strip(),
            "portfolio_images": list(data["portfolio_images"]),
            "shoots": list(
                data["shoots"]
                if "shoots" in data
                else (existing.get("shoots", []) if existing else [])
            ),
            "career_highlight_shoot_id": (
                data["career_highlight_shoot_id"].strip()
                if "career_highlight_shoot_id" in data
                else (existing.get("career_highlight_shoot_id", "") if existing else "")
            ),
            "career_highlight_reason": (
                data["career_highlight_reason"].strip()
                if "career_highlight_reason" in data
                else (existing.get("career_highlight_reason", "") if existing else "")
            ),
            "camera_model": (
                data["camera_model"].strip()
                if "camera_model" in data
                else (existing.get("camera_model", "") if existing else "")
            ),
            "lenses": [
                str(x).strip()
                for x in (
                    data["lenses"]
                    if "lenses" in data
                    else (existing.get("lenses", []) if existing else [])
                )
                if str(x).strip()
            ][:2],
            "gear_note": (
                data["gear_note"].strip()
                if "gear_note" in data
                else (existing.get("gear_note", "") if existing else "")
            ),
            "equipment": list(
                data["equipment"]
                if "equipment" in data
                else (existing.get("equipment", []) if existing else [])
            ),
            "sns_subscription_status": sns_status,
            "sns_subscription_arn": sns_arn,
            "is_active": bool(data.get("is_active", True)),
            "created_at": created_at,
            "updated_at": now,
        }

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO photographers (
                    photographer_id, name, email, public_email, public_phone, owner_email,
                    city, tagline, bio, experience_years,
                    specialties_json, session_rate, session_duration_minutes,
                    cover_image, portfolio_images_json, shoots_json,
                    career_highlight_shoot_id, career_highlight_reason,
                    camera_model, lenses_json, gear_note, equipment_json,
                    sns_subscription_status, sns_subscription_arn,
                    is_active, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(photographer_id) DO UPDATE SET
                    name = excluded.name,
                    email = excluded.email,
                    public_email = excluded.public_email,
                    public_phone = excluded.public_phone,
                    owner_email = excluded.owner_email,
                    city = excluded.city,
                    tagline = excluded.tagline,
                    bio = excluded.bio,
                    experience_years = excluded.experience_years,
                    specialties_json = excluded.specialties_json,
                    session_rate = excluded.session_rate,
                    session_duration_minutes = excluded.session_duration_minutes,
                    cover_image = excluded.cover_image,
                    portfolio_images_json = excluded.portfolio_images_json,
                    shoots_json = excluded.shoots_json,
                    career_highlight_shoot_id = excluded.career_highlight_shoot_id,
                    career_highlight_reason = excluded.career_highlight_reason,
                    camera_model = excluded.camera_model,
                    lenses_json = excluded.lenses_json,
                    gear_note = excluded.gear_note,
                    equipment_json = excluded.equipment_json,
                    sns_subscription_status = excluded.sns_subscription_status,
                    sns_subscription_arn = excluded.sns_subscription_arn,
                    is_active = excluded.is_active,
                    updated_at = excluded.updated_at
                """,
                (
                    record["photographer_id"],
                    record["name"],
                    record["email"],
                    record["public_email"],
                    record["public_phone"],
                    record["owner_email"],
                    record["city"],
                    record["tagline"],
                    record["bio"],
                    record["experience_years"],
                    json.dumps(record["specialties"]),
                    record["session_rate"],
                    record["session_duration_minutes"],
                    record["cover_image"],
                    json.dumps(record["portfolio_images"]),
                    json.dumps(record["shoots"]),
                    record["career_highlight_shoot_id"],
                    record["career_highlight_reason"],
                    record["camera_model"],
                    json.dumps(record["lenses"]),
                    record["gear_note"],
                    json.dumps(record["equipment"]),
                    record["sns_subscription_status"],
                    record["sns_subscription_arn"],
                    1 if record["is_active"] else 0,
                    record["created_at"],
                    record["updated_at"],
                ),
            )
            conn.execute("COMMIT")
            return record
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def list_slots(
        self,
        photographer_id: str,
        status: Optional[str] = None,
        date_from: Optional[str] = None,
        slot_date: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            clauses = ["photographer_id = ?"]
            params: List[Any] = [photographer_id]
            if status:
                clauses.append("status = ?")
                params.append(status)
            if date_from:
                clauses.append("slot_date >= ?")
                params.append(date_from)
            if slot_date:
                clauses.append("slot_date = ?")
                params.append(slot_date)
            sql = (
                "SELECT * FROM availability WHERE "
                + " AND ".join(clauses)
                + " ORDER BY slot_date ASC, start_time ASC"
            )
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_slot(self, photographer_id: str, slot_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM availability WHERE photographer_id = ? AND slot_id = ?",
                (photographer_id, slot_id),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def add_slot(
        self,
        photographer_id: str,
        slot_date: str,
        start_time: str,
        end_time: str,
        status: str = "available",
        notes: str = "",
    ) -> Dict[str, Any]:
        norm_date, norm_start, norm_end, norm_status = _validate_slot_inputs(
            slot_date, start_time, end_time, status
        )
        if not self.get_photographer(photographer_id):
            raise SlotNotFoundError("Photographer not found.")

        slot_id = _make_slot_id(norm_date, norm_start, norm_end)
        now = _utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT * FROM availability WHERE photographer_id = ? AND slot_date = ?",
                (photographer_id, norm_date),
            ).fetchall()
            for row in existing:
                if times_overlap(norm_start, norm_end, row["start_time"], row["end_time"]):
                    raise SlotOverlapError(
                        f"Conflicts with existing {row['status']} time slot "
                        f"{row['start_time']}–{row['end_time']} on {norm_date}."
                    )

            slot = {
                "photographer_id": photographer_id,
                "slot_id": slot_id,
                "slot_date": norm_date,
                "start_time": norm_start,
                "end_time": norm_end,
                "status": norm_status,
                "booking_id": "",
                "booked_by_email": "",
                "submission_token": "",
                "notes": (notes or "").strip(),
                "created_at": now,
                "updated_at": now,
            }
            conn.execute(
                """
                INSERT INTO availability (
                    photographer_id, slot_id, slot_date, start_time, end_time,
                    status, booking_id, booked_by_email, submission_token, notes,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    slot["photographer_id"],
                    slot["slot_id"],
                    slot["slot_date"],
                    slot["start_time"],
                    slot["end_time"],
                    slot["status"],
                    slot["booking_id"],
                    slot["booked_by_email"],
                    slot["submission_token"],
                    slot["notes"],
                    slot["created_at"],
                    slot["updated_at"],
                ),
            )
            conn.execute("COMMIT")
            return slot
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def set_slot_status(
        self,
        photographer_id: str,
        slot_id: str,
        target_status: str,
    ) -> Dict[str, Any]:
        if target_status not in ("available", "blocked"):
            raise ValidationError("Target status must be 'available' or 'blocked'.")
        expected_status = "blocked" if target_status == "available" else "available"
        now = _utc_now_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM availability WHERE photographer_id = ? AND slot_id = ?",
                (photographer_id, slot_id),
            ).fetchone()
            if not row:
                raise SlotNotFoundError("Time slot not found.")
            if row["status"] == "booked":
                raise SlotProtectedError(
                    "This slot already has a confirmed reservation and cannot be blocked or modified."
                )
            if row["status"] != expected_status:
                conn.execute("COMMIT")
                return dict(row)

            cur = conn.execute(
                """
                UPDATE availability
                SET status = ?, updated_at = ?
                WHERE photographer_id = ? AND slot_id = ? AND status = ?
                """,
                (target_status, now, photographer_id, slot_id, expected_status),
            )
            if cur.rowcount != 1:
                raise SlotProtectedError("Slot status changed concurrently; please refresh.")
            updated = conn.execute(
                "SELECT * FROM availability WHERE photographer_id = ? AND slot_id = ?",
                (photographer_id, slot_id),
            ).fetchone()
            conn.execute("COMMIT")
            return dict(updated)
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def delete_slot(self, photographer_id: str, slot_id: str) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM availability WHERE photographer_id = ? AND slot_id = ?",
                (photographer_id, slot_id),
            ).fetchone()
            if not row:
                raise SlotNotFoundError("Time slot not found.")
            if row["status"] == "booked":
                raise SlotProtectedError(
                    "This slot holds an active reservation and is protected from deletion."
                )
            cur = conn.execute(
                """
                DELETE FROM availability
                WHERE photographer_id = ? AND slot_id = ? AND status != 'booked'
                """,
                (photographer_id, slot_id),
            )
            if cur.rowcount != 1:
                raise SlotProtectedError("Cannot delete a booked slot.")
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def claim_slot_and_create_booking(
        self,
        photographer_id: str,
        slot_id: str,
        client_email: str,
        client_name: str,
        client_phone: str,
        session_type: str,
        session_notes: str,
        submission_token: str,
    ) -> Tuple[Dict[str, Any], bool]:
        clean_email = normalize_email(client_email)
        token = (submission_token or "").strip() or str(uuid.uuid4())
        now = _utc_now_iso()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            photographer = conn.execute(
                "SELECT * FROM photographers WHERE photographer_id = ?",
                (photographer_id,),
            ).fetchone()
            if not photographer:
                raise SlotNotFoundError("Photographer not found.")

            slot = conn.execute(
                "SELECT * FROM availability WHERE photographer_id = ? AND slot_id = ?",
                (photographer_id, slot_id),
            ).fetchone()
            if not slot:
                raise SlotNotFoundError("Selected time slot was not found.")

            if slot["status"] == "booked":
                if (
                    slot["booked_by_email"] == clean_email
                    and slot["submission_token"] == token
                    and slot["booking_id"]
                ):
                    existing = conn.execute(
                        "SELECT * FROM bookings WHERE booking_id = ?",
                        (slot["booking_id"],),
                    ).fetchone()
                    conn.execute("COMMIT")
                    if existing:
                        return dict(existing), True
                raise SlotTakenError("Sorry, that time slot was just reserved by another client.")

            if slot["status"] != "available":
                raise SlotTakenError("Sorry, that time slot is currently unavailable.")

            booking_id = str(uuid.uuid4())
            booking_ref = _make_booking_ref(slot["slot_date"])
            cur = conn.execute(
                """
                UPDATE availability
                SET status = 'booked',
                    booking_id = ?,
                    booked_by_email = ?,
                    submission_token = ?,
                    updated_at = ?
                WHERE photographer_id = ? AND slot_id = ? AND status = 'available'
                """,
                (booking_id, clean_email, token, now, photographer_id, slot_id),
            )
            if cur.rowcount != 1:
                raise SlotTakenError("Sorry, that time slot was just reserved.")

            booking = {
                "booking_id": booking_id,
                "booking_ref": booking_ref,
                "submission_token": token,
                "client_email": clean_email,
                "client_name": client_name.strip(),
                "client_phone": (client_phone or "").strip(),
                "photographer_id": photographer["photographer_id"],
                "photographer_name": photographer["name"],
                "photographer_email": photographer["email"],
                "slot_id": slot["slot_id"],
                "slot_date": slot["slot_date"],
                "start_time": slot["start_time"],
                "end_time": slot["end_time"],
                "session_type": (session_type or "").strip() or "Photography Session",
                "session_notes": (session_notes or "").strip(),
                "status": "confirmed",
                "notification_status": "pending",
                "notification_log": "{}",
                "notification_attempts": 0,
                "created_at": now,
            }
            conn.execute(
                """
                INSERT INTO bookings (
                    booking_id, booking_ref, submission_token,
                    client_email, client_name, client_phone,
                    photographer_id, photographer_name, photographer_email,
                    slot_id, slot_date, start_time, end_time,
                    session_type, session_notes, status,
                    notification_status, notification_log, notification_attempts, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    booking["booking_id"],
                    booking["booking_ref"],
                    booking["submission_token"],
                    booking["client_email"],
                    booking["client_name"],
                    booking["client_phone"],
                    booking["photographer_id"],
                    booking["photographer_name"],
                    booking["photographer_email"],
                    booking["slot_id"],
                    booking["slot_date"],
                    booking["start_time"],
                    booking["end_time"],
                    booking["session_type"],
                    booking["session_notes"],
                    booking["status"],
                    booking["notification_status"],
                    booking["notification_log"],
                    booking["notification_attempts"],
                    booking["created_at"],
                ),
            )
            conn.execute("COMMIT")
            return booking, False
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def get_booking(self, booking_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM bookings WHERE booking_id = ?",
                (booking_id,),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def list_bookings_for_client(self, client_email: str) -> List[Dict[str, Any]]:
        clean_email = normalize_email(client_email)
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT * FROM bookings
                WHERE client_email = ?
                ORDER BY slot_date ASC, start_time ASC
                """,
                (clean_email,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def list_bookings_admin(
        self,
        slot_date: Optional[str] = None,
        photographer_id: Optional[str] = None,
        notification_status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            clauses: List[str] = []
            params: List[Any] = []
            if slot_date:
                clauses.append("slot_date = ?")
                params.append(slot_date.strip())
            if photographer_id:
                clauses.append("photographer_id = ?")
                params.append(photographer_id.strip())
            if notification_status:
                clauses.append("notification_status = ?")
                params.append(notification_status.strip())
            where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM bookings {where_sql} ORDER BY slot_date ASC, start_time ASC",
                tuple(params),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def update_booking_notification(
        self,
        booking_id: str,
        notification_status: str,
        notification_log: str,
        notification_attempts: int,
    ) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE bookings
                SET notification_status = ?, notification_log = ?, notification_attempts = ?
                WHERE booking_id = ?
                """,
                (notification_status, notification_log, notification_attempts, booking_id),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def record_local_email(
        self,
        recipient_email: str,
        recipient_role: str,
        email_kind: str,
        subject: str,
        body: str,
        booking_id: str = "",
    ) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO local_emails (
                    recipient_email, recipient_role, email_kind,
                    subject, body, booking_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    normalize_email(recipient_email),
                    recipient_role,
                    email_kind,
                    subject,
                    body,
                    booking_id,
                    _utc_now_iso(),
                ),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def list_local_emails(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM local_emails ORDER BY email_id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_review_by_booking(self, booking_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM reviews WHERE booking_id = ?",
                (booking_id,),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def upsert_review(
        self,
        *,
        booking_id: str,
        photographer_id: str,
        client_email: str,
        client_name: str,
        rating: int,
        comment: str,
    ) -> Dict[str, Any]:
        now_iso = utc_now_iso()
        existing = self.get_review_by_booking(booking_id)
        conn = self._connect()
        try:
            if existing:
                conn.execute(
                    """
                    UPDATE reviews
                    SET rating = ?, comment = ?, updated_at = ?
                    WHERE booking_id = ?
                    """,
                    (int(rating), comment.strip(), now_iso, booking_id),
                )
                conn.commit()
                row = conn.execute(
                    "SELECT * FROM reviews WHERE booking_id = ?", (booking_id,)
                ).fetchone()
                return dict(row)
            review_id = f"rev-{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO reviews (
                    review_id, booking_id, photographer_id,
                    client_email, client_name, rating, comment,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    booking_id,
                    photographer_id,
                    normalize_email(client_email),
                    client_name.strip(),
                    int(rating),
                    comment.strip(),
                    now_iso,
                    now_iso,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM reviews WHERE review_id = ?", (review_id,)
            ).fetchone()
            return dict(row)
        finally:
            conn.close()

    def list_reviews_for_photographer(self, photographer_id: str) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM reviews WHERE photographer_id = ? ORDER BY created_at DESC",
                (photographer_id,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_photographer_rating_summary(self, photographer_id: str) -> Dict[str, Any]:
        reviews = self.list_reviews_for_photographer(photographer_id)
        count = len(reviews)
        if count == 0:
            return {"average": 0.0, "count": 0, "label": "No reviews yet"}
        avg = round(sum(int(r["rating"]) for r in reviews) / count, 1)
        return {"average": avg, "count": count, "label": f"{avg} out of 5 · {count} review{'s' if count != 1 else ''}"}


class DynamoStore:
    """Amazon DynamoDB store using boto3 conditional transactions for booking safety."""

    backend_name = "aws_dynamodb"

    def __init__(
        self,
        aws_region: str = "ap-south-1",
        table_prefix: str = "CaptureMoments_",
        endpoint_url: Optional[str] = None,
        client=None,
    ):
        self.aws_region = aws_region
        self.table_prefix = table_prefix
        self.endpoint_url = endpoint_url
        self._client = client
        self._serializer = TypeSerializer()
        self._deserializer = TypeDeserializer()

        self.users_table = f"{table_prefix}Users"
        self.photographers_table = f"{table_prefix}Photographers"
        self.availability_table = f"{table_prefix}Availability"
        self.bookings_table = f"{table_prefix}Bookings"

    @property
    def client(self):
        if self._client is None:
            kwargs: Dict[str, Any] = {"region_name": self.aws_region}
            if self.endpoint_url:
                kwargs["endpoint_url"] = self.endpoint_url
            self._client = boto3.client("dynamodb", **kwargs)
        return self._client

    def _serialize_item(self, data: Dict[str, Any]) -> Dict[str, Any]:
        return {k: self._serializer.serialize(v) for k, v in data.items() if v is not None}

    def _deserialize_item(self, item: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not item:
            return None
        result = {k: self._deserializer.deserialize(v) for k, v in item.items()}
        for int_key in ("session_duration_minutes", "notification_attempts"):
            if int_key in result and result[int_key] is not None:
                result[int_key] = int(result[int_key])
        return result

    def _serialize_val(self, val: Any) -> Dict[str, Any]:
        return self._serializer.serialize(val)

    def ensure_tables(self) -> List[str]:
        """Create the 4 DynamoDB tables if they do not exist yet."""
        existing = set(self.client.list_tables().get("TableNames", []))
        created: List[str] = []

        definitions = [
            {
                "TableName": self.users_table,
                "KeySchema": [{"AttributeName": "email", "KeyType": "HASH"}],
                "AttributeDefinitions": [{"AttributeName": "email", "AttributeType": "S"}],
                "BillingMode": "PAY_PER_REQUEST",
            },
            {
                "TableName": self.photographers_table,
                "KeySchema": [{"AttributeName": "photographer_id", "KeyType": "HASH"}],
                "AttributeDefinitions": [{"AttributeName": "photographer_id", "AttributeType": "S"}],
                "BillingMode": "PAY_PER_REQUEST",
            },
            {
                "TableName": self.availability_table,
                "KeySchema": [
                    {"AttributeName": "photographer_id", "KeyType": "HASH"},
                    {"AttributeName": "slot_id", "KeyType": "RANGE"},
                ],
                "AttributeDefinitions": [
                    {"AttributeName": "photographer_id", "AttributeType": "S"},
                    {"AttributeName": "slot_id", "AttributeType": "S"},
                ],
                "BillingMode": "PAY_PER_REQUEST",
            },
            {
                "TableName": self.bookings_table,
                "KeySchema": [{"AttributeName": "booking_id", "KeyType": "HASH"}],
                "AttributeDefinitions": [
                    {"AttributeName": "booking_id", "AttributeType": "S"},
                    {"AttributeName": "client_email", "AttributeType": "S"},
                    {"AttributeName": "created_at", "AttributeType": "S"},
                    {"AttributeName": "slot_date", "AttributeType": "S"},
                    {"AttributeName": "start_time", "AttributeType": "S"},
                    {"AttributeName": "photographer_id", "AttributeType": "S"},
                ],
                "GlobalSecondaryIndexes": [
                    {
                        "IndexName": "client_email-created_at-index",
                        "KeySchema": [
                            {"AttributeName": "client_email", "KeyType": "HASH"},
                            {"AttributeName": "created_at", "KeyType": "RANGE"},
                        ],
                        "Projection": {"ProjectionType": "ALL"},
                    },
                    {
                        "IndexName": "slot_date-start_time-index",
                        "KeySchema": [
                            {"AttributeName": "slot_date", "KeyType": "HASH"},
                            {"AttributeName": "start_time", "KeyType": "RANGE"},
                        ],
                        "Projection": {"ProjectionType": "ALL"},
                    },
                    {
                        "IndexName": "photographer_id-slot_date-index",
                        "KeySchema": [
                            {"AttributeName": "photographer_id", "KeyType": "HASH"},
                            {"AttributeName": "slot_date", "KeyType": "RANGE"},
                        ],
                        "Projection": {"ProjectionType": "ALL"},
                    },
                ],
                "BillingMode": "PAY_PER_REQUEST",
            },
        ]

        for table_def in definitions:
            name = table_def["TableName"]
            if name in existing:
                continue
            self.client.create_table(**table_def)
            waiter = self.client.get_waiter("table_exists")
            waiter.wait(TableName=name)
            created.append(name)
        return created

    def _scan_all(self, table_name: str) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        kwargs: Dict[str, Any] = {"TableName": table_name}
        while True:
            resp = self.client.scan(**kwargs)
            for raw in resp.get("Items", []):
                decoded = self._deserialize_item(raw)
                if decoded is not None:
                    items.append(decoded)
            if "LastEvaluatedKey" not in resp:
                break
            kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
        return items

    def _query_all(self, **kwargs) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        while True:
            resp = self.client.query(**kwargs)
            for raw in resp.get("Items", []):
                decoded = self._deserialize_item(raw)
                if decoded is not None:
                    items.append(decoded)
            if "LastEvaluatedKey" not in resp:
                break
            kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
        return items

    def create_user(
        self,
        email: str,
        full_name: str,
        password_hash: str,
        role: str = "client",
        phone: str = "",
        city: str = "",
        preferred_contact: str = "email",
        photographer_id: str = "",
    ) -> Dict[str, Any]:
        clean_email = normalize_email(email)
        if not clean_email or not full_name.strip():
            raise ValidationError("Name and email are required.")
        if role not in ("client", "photographer", "admin"):
            raise ValidationError("Invalid account role.")
        pref = (preferred_contact or "email").strip().lower()
        if pref not in ("email", "phone"):
            pref = "email"
        user = {
            "email": clean_email,
            "user_id": str(uuid.uuid4()),
            "full_name": full_name.strip(),
            "phone": (phone or "").strip(),
            "city": (city or "").strip(),
            "preferred_contact": pref,
            "password_hash": password_hash,
            "role": role,
            "photographer_id": (photographer_id or "").strip(),
            "sns_subscription_status": "not_subscribed",
            "sns_subscription_arn": "",
            "created_at": _utc_now_iso(),
        }
        try:
            self.client.put_item(
                TableName=self.users_table,
                Item=self._serialize_item(user),
                ConditionExpression="attribute_not_exists(email)",
            )
            return user
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                raise DuplicateEmailError("An account with this email already exists.") from exc
            raise

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        clean_email = normalize_email(email)
        if not clean_email:
            return None
        resp = self.client.get_item(
            TableName=self.users_table,
            Key={"email": self._serialize_val(clean_email)},
        )
        return self._deserialize_item(resp.get("Item"))

    def update_user_profile(
        self,
        email: str,
        full_name: str,
        phone: str = "",
        city: str = "",
        preferred_contact: str = "email",
    ) -> Optional[Dict[str, Any]]:
        clean_email = normalize_email(email)
        pref = (preferred_contact or "email").strip().lower()
        if pref not in ("email", "phone"):
            pref = "email"
        resp = self.client.update_item(
            TableName=self.users_table,
            Key={"email": self._serialize_val(clean_email)},
            UpdateExpression="SET full_name = :fn, phone = :ph, city = :ct, preferred_contact = :pc",
            ExpressionAttributeValues={
                ":fn": self._serialize_val(full_name.strip()),
                ":ph": self._serialize_val((phone or "").strip()),
                ":ct": self._serialize_val((city or "").strip()),
                ":pc": self._serialize_val(pref),
            },
            ReturnValues="ALL_NEW",
        )
        return self._deserialize_item(resp.get("Attributes"))

    def update_recipient_subscription(
        self,
        email: str,
        role: str,
        status: str,
        subscription_arn: str,
    ) -> None:
        clean_email = normalize_email(email)
        existing_user = self.get_user_by_email(clean_email)
        if existing_user:
            self.client.update_item(
                TableName=self.users_table,
                Key={"email": self._serialize_val(clean_email)},
                UpdateExpression="SET sns_subscription_status = :st, sns_subscription_arn = :arn",
                ExpressionAttributeValues={
                    ":st": self._serialize_val(status),
                    ":arn": self._serialize_val(subscription_arn),
                },
            )
        for p in self.list_photographers(active_only=False):
            if normalize_email(p.get("email", "")) == clean_email:
                self.client.update_item(
                    TableName=self.photographers_table,
                    Key={"photographer_id": self._serialize_val(p["photographer_id"])},
                    UpdateExpression=(
                        "SET sns_subscription_status = :st, sns_subscription_arn = :arn, updated_at = :now"
                    ),
                    ExpressionAttributeValues={
                        ":st": self._serialize_val(status),
                        ":arn": self._serialize_val(subscription_arn),
                        ":now": self._serialize_val(_utc_now_iso()),
                    },
                )

    def list_photographers(self, active_only: bool = True) -> List[Dict[str, Any]]:
        items = self._scan_all(self.photographers_table)
        if active_only:
            items = [p for p in items if p.get("is_active", True)]
        return sorted(items, key=lambda p: p.get("name", "").lower())

    def get_photographer(self, photographer_id: str) -> Optional[Dict[str, Any]]:
        resp = self.client.get_item(
            TableName=self.photographers_table,
            Key={"photographer_id": self._serialize_val(photographer_id)},
        )
        return self._deserialize_item(resp.get("Item"))

    def upsert_photographer(self, data: Dict[str, Any]) -> Dict[str, Any]:
        now = _utc_now_iso()
        photographer_id = (data.get("photographer_id") or "").strip()
        if not photographer_id:
            slug = "".join(ch if ch.isalnum() else "-" for ch in data["name"].lower()).strip("-")
            slug = "-".join(part for part in slug.split("-") if part)[:32]
            photographer_id = f"ph-{slug}-{secrets.token_hex(2)}"

        existing = self.get_photographer(photographer_id)
        created_at = existing["created_at"] if existing else now
        record = {
            "photographer_id": photographer_id,
            "name": data["name"].strip(),
            "email": normalize_email(data["email"]),
            "public_email": (
                normalize_email(data["public_email"])
                if "public_email" in data and data["public_email"]
                else (
                    ""
                    if "public_email" in data
                    else (existing.get("public_email", "") if existing else "")
                )
            ),
            "public_phone": (
                data["public_phone"].strip()
                if "public_phone" in data
                else (existing.get("public_phone", "") if existing else "")
            ),
            "owner_email": (
                normalize_email(data["owner_email"])
                if "owner_email" in data and data["owner_email"]
                else (existing.get("owner_email", "") if existing else "")
            ),
            "city": data["city"].strip(),
            "tagline": data["tagline"].strip(),
            "bio": data["bio"].strip(),
            "experience_years": int(
                data.get("experience_years")
                if "experience_years" in data and data.get("experience_years") is not None
                else (existing.get("experience_years", 5) if existing else 5)
            ),
            "specialties": list(data["specialties"]),
            "session_rate": data["session_rate"].strip(),
            "session_duration_minutes": int(data.get("session_duration_minutes") or 90),
            "cover_image": data["cover_image"].strip(),
            "portfolio_images": list(data["portfolio_images"]),
            "shoots": list(
                data["shoots"]
                if "shoots" in data
                else (existing.get("shoots", []) if existing else [])
            ),
            "career_highlight_shoot_id": (
                data["career_highlight_shoot_id"].strip()
                if "career_highlight_shoot_id" in data
                else (existing.get("career_highlight_shoot_id", "") if existing else "")
            ),
            "career_highlight_reason": (
                data["career_highlight_reason"].strip()
                if "career_highlight_reason" in data
                else (existing.get("career_highlight_reason", "") if existing else "")
            ),
            "camera_model": (
                data["camera_model"].strip()
                if "camera_model" in data
                else (existing.get("camera_model", "") if existing else "")
            ),
            "lenses": [
                str(x).strip()
                for x in (
                    data["lenses"]
                    if "lenses" in data
                    else (existing.get("lenses", []) if existing else [])
                )
                if str(x).strip()
            ][:2],
            "gear_note": (
                data["gear_note"].strip()
                if "gear_note" in data
                else (existing.get("gear_note", "") if existing else "")
            ),
            "equipment": list(
                data["equipment"]
                if "equipment" in data
                else (existing.get("equipment", []) if existing else [])
            ),
            "sns_subscription_status": data.get(
                "sns_subscription_status",
                existing.get("sns_subscription_status", "not_subscribed") if existing else "not_subscribed",
            ),
            "sns_subscription_arn": data.get(
                "sns_subscription_arn",
                existing.get("sns_subscription_arn", "") if existing else "",
            ),
            "is_active": bool(data.get("is_active", True)),
            "created_at": created_at,
            "updated_at": now,
        }
        self.client.put_item(
            TableName=self.photographers_table,
            Item=self._serialize_item(record),
        )
        return record

    def list_slots(
        self,
        photographer_id: str,
        status: Optional[str] = None,
        date_from: Optional[str] = None,
        slot_date: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        expr_vals: Dict[str, Any] = {":pid": self._serialize_val(photographer_id)}
        key_expr = "photographer_id = :pid"
        if slot_date:
            key_expr += " AND begins_with(slot_id, :prefix)"
            expr_vals[":prefix"] = self._serialize_val(f"{slot_date}_")

        items = self._query_all(
            TableName=self.availability_table,
            KeyConditionExpression=key_expr,
            ExpressionAttributeValues=expr_vals,
        )
        if status:
            items = [s for s in items if s.get("status") == status]
        if date_from:
            items = [s for s in items if s.get("slot_date", "") >= date_from]
        if slot_date:
            items = [s for s in items if s.get("slot_date") == slot_date]
        return sorted(items, key=lambda s: (s.get("slot_date", ""), s.get("start_time", "")))

    def get_slot(self, photographer_id: str, slot_id: str) -> Optional[Dict[str, Any]]:
        resp = self.client.get_item(
            TableName=self.availability_table,
            Key={
                "photographer_id": self._serialize_val(photographer_id),
                "slot_id": self._serialize_val(slot_id),
            },
        )
        return self._deserialize_item(resp.get("Item"))

    def add_slot(
        self,
        photographer_id: str,
        slot_date: str,
        start_time: str,
        end_time: str,
        status: str = "available",
        notes: str = "",
    ) -> Dict[str, Any]:
        norm_date, norm_start, norm_end, norm_status = _validate_slot_inputs(
            slot_date, start_time, end_time, status
        )
        if not self.get_photographer(photographer_id):
            raise SlotNotFoundError("Photographer not found.")

        existing = self.list_slots(photographer_id, slot_date=norm_date)
        for row in existing:
            if times_overlap(norm_start, norm_end, row["start_time"], row["end_time"]):
                raise SlotOverlapError(
                    f"Conflicts with existing {row['status']} time slot "
                    f"{row['start_time']}–{row['end_time']} on {norm_date}."
                )

        slot_id = _make_slot_id(norm_date, norm_start, norm_end)
        now = _utc_now_iso()
        slot = {
            "photographer_id": photographer_id,
            "slot_id": slot_id,
            "slot_date": norm_date,
            "start_time": norm_start,
            "end_time": norm_end,
            "status": norm_status,
            "booking_id": "",
            "booked_by_email": "",
            "submission_token": "",
            "notes": (notes or "").strip(),
            "created_at": now,
            "updated_at": now,
        }
        try:
            self.client.put_item(
                TableName=self.availability_table,
                Item=self._serialize_item(slot),
                ConditionExpression="attribute_not_exists(slot_id)",
            )
            return slot
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                raise SlotOverlapError("A slot with that exact time window already exists.") from exc
            raise

    def set_slot_status(
        self,
        photographer_id: str,
        slot_id: str,
        target_status: str,
    ) -> Dict[str, Any]:
        if target_status not in ("available", "blocked"):
            raise ValidationError("Target status must be 'available' or 'blocked'.")
        expected_status = "blocked" if target_status == "available" else "available"
        current = self.get_slot(photographer_id, slot_id)
        if not current:
            raise SlotNotFoundError("Time slot not found.")
        if current.get("status") == "booked":
            raise SlotProtectedError(
                "This slot already has a confirmed reservation and cannot be blocked or modified."
            )
        if current.get("status") == target_status:
            return current

        try:
            resp = self.client.update_item(
                TableName=self.availability_table,
                Key={
                    "photographer_id": self._serialize_val(photographer_id),
                    "slot_id": self._serialize_val(slot_id),
                },
                ConditionExpression="attribute_exists(slot_id) AND #status = :expected",
                UpdateExpression="SET #status = :target, updated_at = :now",
                ExpressionAttributeNames={"#status": "status"},
                ExpressionAttributeValues={
                    ":expected": self._serialize_val(expected_status),
                    ":target": self._serialize_val(target_status),
                    ":now": self._serialize_val(_utc_now_iso()),
                },
                ReturnValues="ALL_NEW",
            )
            return self._deserialize_item(resp.get("Attributes")) or current
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                raise SlotProtectedError(
                    "Slot state changed (it may have just been booked); refresh before retrying."
                ) from exc
            raise

    def delete_slot(self, photographer_id: str, slot_id: str) -> None:
        current = self.get_slot(photographer_id, slot_id)
        if not current:
            raise SlotNotFoundError("Time slot not found.")
        if current.get("status") == "booked":
            raise SlotProtectedError(
                "This slot holds an active reservation and is protected from deletion."
            )
        try:
            self.client.delete_item(
                TableName=self.availability_table,
                Key={
                    "photographer_id": self._serialize_val(photographer_id),
                    "slot_id": self._serialize_val(slot_id),
                },
                ConditionExpression="attribute_exists(slot_id) AND #status <> :booked",
                ExpressionAttributeNames={"#status": "status"},
                ExpressionAttributeValues={":booked": self._serialize_val("booked")},
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                raise SlotProtectedError("Cannot delete a booked slot.") from exc
            raise

    def claim_slot_and_create_booking(
        self,
        photographer_id: str,
        slot_id: str,
        client_email: str,
        client_name: str,
        client_phone: str,
        session_type: str,
        session_notes: str,
        submission_token: str,
    ) -> Tuple[Dict[str, Any], bool]:
        clean_email = normalize_email(client_email)
        token = (submission_token or "").strip() or str(uuid.uuid4())

        photographer = self.get_photographer(photographer_id)
        if not photographer:
            raise SlotNotFoundError("Photographer not found.")

        slot = self.get_slot(photographer_id, slot_id)
        if not slot:
            raise SlotNotFoundError("Selected time slot was not found.")

        if slot.get("status") == "booked":
            if (
                slot.get("booked_by_email") == clean_email
                and slot.get("submission_token") == token
                and slot.get("booking_id")
            ):
                existing = self.get_booking(slot["booking_id"])
                if existing:
                    return existing, True
            raise SlotTakenError("Sorry, that time slot was just reserved by another client.")

        if slot.get("status") != "available":
            raise SlotTakenError("Sorry, that time slot is currently unavailable.")

        now = _utc_now_iso()
        booking_id = str(uuid.uuid4())
        booking_ref = _make_booking_ref(slot["slot_date"])
        booking = {
            "booking_id": booking_id,
            "booking_ref": booking_ref,
            "submission_token": token,
            "client_email": clean_email,
            "client_name": client_name.strip(),
            "client_phone": (client_phone or "").strip(),
            "photographer_id": photographer["photographer_id"],
            "photographer_name": photographer["name"],
            "photographer_email": photographer["email"],
            "slot_id": slot["slot_id"],
            "slot_date": slot["slot_date"],
            "start_time": slot["start_time"],
            "end_time": slot["end_time"],
            "session_type": (session_type or "").strip() or "Photography Session",
            "session_notes": (session_notes or "").strip(),
            "status": "confirmed",
            "notification_status": "pending",
            "notification_log": "{}",
            "notification_attempts": 0,
            "created_at": now,
        }

        try:
            self.client.transact_write_items(
                TransactItems=[
                    {
                        "Update": {
                            "TableName": self.availability_table,
                            "Key": {
                                "photographer_id": self._serialize_val(photographer_id),
                                "slot_id": self._serialize_val(slot_id),
                            },
                            "ConditionExpression": "attribute_exists(slot_id) AND #status = :avail",
                            "UpdateExpression": (
                                "SET #status = :booked, booking_id = :bid, "
                                "booked_by_email = :email, submission_token = :tok, updated_at = :now"
                            ),
                            "ExpressionAttributeNames": {"#status": "status"},
                            "ExpressionAttributeValues": {
                                ":avail": self._serialize_val("available"),
                                ":booked": self._serialize_val("booked"),
                                ":bid": self._serialize_val(booking_id),
                                ":email": self._serialize_val(clean_email),
                                ":tok": self._serialize_val(token),
                                ":now": self._serialize_val(now),
                            },
                        }
                    },
                    {
                        "Put": {
                            "TableName": self.bookings_table,
                            "Item": self._serialize_item(booking),
                            "ConditionExpression": "attribute_not_exists(booking_id)",
                        }
                    },
                ]
            )
            return booking, False
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in ("TransactionCanceledException", "ConditionalCheckFailedException"):
                latest_slot = self.get_slot(photographer_id, slot_id)
                if (
                    latest_slot
                    and latest_slot.get("status") == "booked"
                    and latest_slot.get("booked_by_email") == clean_email
                    and latest_slot.get("submission_token") == token
                    and latest_slot.get("booking_id")
                ):
                    existing = self.get_booking(latest_slot["booking_id"])
                    if existing:
                        return existing, True
                raise SlotTakenError(
                    "Sorry, that time slot was just reserved by another client."
                ) from exc
            raise

    def get_booking(self, booking_id: str) -> Optional[Dict[str, Any]]:
        resp = self.client.get_item(
            TableName=self.bookings_table,
            Key={"booking_id": self._serialize_val(booking_id)},
        )
        return self._deserialize_item(resp.get("Item"))

    def list_bookings_for_client(self, client_email: str) -> List[Dict[str, Any]]:
        clean_email = normalize_email(client_email)
        items = self._query_all(
            TableName=self.bookings_table,
            IndexName="client_email-created_at-index",
            KeyConditionExpression="client_email = :email",
            ExpressionAttributeValues={":email": self._serialize_val(clean_email)},
        )
        return sorted(items, key=lambda b: (b.get("slot_date", ""), b.get("start_time", "")))

    def list_bookings_admin(
        self,
        slot_date: Optional[str] = None,
        photographer_id: Optional[str] = None,
        notification_status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        if slot_date:
            items = self._query_all(
                TableName=self.bookings_table,
                IndexName="slot_date-start_time-index",
                KeyConditionExpression="slot_date = :d",
                ExpressionAttributeValues={":d": self._serialize_val(slot_date.strip())},
            )
            if photographer_id:
                items = [b for b in items if b.get("photographer_id") == photographer_id.strip()]
        elif photographer_id:
            items = self._query_all(
                TableName=self.bookings_table,
                IndexName="photographer_id-slot_date-index",
                KeyConditionExpression="photographer_id = :pid",
                ExpressionAttributeValues={":pid": self._serialize_val(photographer_id.strip())},
            )
        else:
            items = self._scan_all(self.bookings_table)

        if notification_status:
            items = [
                b for b in items if b.get("notification_status") == notification_status.strip()
            ]
        return sorted(items, key=lambda b: (b.get("slot_date", ""), b.get("start_time", "")))

    def update_booking_notification(
        self,
        booking_id: str,
        notification_status: str,
        notification_log: str,
        notification_attempts: int,
    ) -> None:
        self.client.update_item(
            TableName=self.bookings_table,
            Key={"booking_id": self._serialize_val(booking_id)},
            UpdateExpression=(
                "SET notification_status = :st, notification_log = :log, notification_attempts = :att"
            ),
            ExpressionAttributeValues={
                ":st": self._serialize_val(notification_status),
                ":log": self._serialize_val(notification_log),
                ":att": self._serialize_val(int(notification_attempts)),
            },
        )

    def record_local_email(self, **kwargs) -> None:
        return None

    def list_local_emails(self, limit: int = 50) -> List[Dict[str, Any]]:
        return []

    def get_review_by_booking(self, booking_id: str) -> Optional[Dict[str, Any]]:
        return None

    def upsert_review(self, **kwargs: Any) -> Dict[str, Any]:
        return {
            "review_id": f"rev-{uuid.uuid4().hex[:12]}",
            "booking_id": kwargs.get("booking_id", ""),
            "photographer_id": kwargs.get("photographer_id", ""),
            "client_name": kwargs.get("client_name", "Client"),
            "rating": int(kwargs.get("rating", 5)),
            "comment": kwargs.get("comment", ""),
            "created_at": utc_now_iso(),
            "updated_at": utc_now_iso(),
        }

    def list_reviews_for_photographer(self, photographer_id: str) -> List[Dict[str, Any]]:
        return []

    def get_photographer_rating_summary(self, photographer_id: str) -> Dict[str, Any]:
        return {"average": 0.0, "count": 0, "label": "No reviews yet"}


# =============================================================================
# 5. NOTIFICATIONS (LOCAL SIMULATION & AMAZON SNS)
# =============================================================================


class NotificationService:
    """Handles booking emails and subscription confirmation via AWS SNS or local simulation."""

    def __init__(
        self,
        backend: str,
        store,
        reporter,
        aws_region: str = "ap-south-1",
        sns_topic_arn: str = "",
        studio_timezone: str = "IST (UTC+05:30)",
        sns_client=None,
    ):
        self.backend = backend
        self.store = store
        self.reporter = reporter
        self.aws_region = aws_region
        self.sns_topic_arn = sns_topic_arn
        self.studio_timezone = studio_timezone
        self._sns_client = sns_client

    def _get_sns(self):
        if self._sns_client is None:
            self._sns_client = boto3.client("sns", region_name=self.aws_region)
        return self._sns_client

    def is_local(self) -> bool:
        return self.backend != "sns"

    def _build_client_email(self, booking: Dict[str, Any]) -> Dict[str, str]:
        subject = f"CaptureMoments Booking Confirmed ({booking['booking_ref']})"
        lines = [
            f"Hello {booking['client_name']},",
            "",
            "Your photography session is confirmed!",
            "",
            f"Booking Reference: {booking['booking_ref']}",
            f"Photographer: {booking['photographer_name']}",
            f"Date: {booking['slot_date']}",
            f"Time: {booking['start_time']} - {booking['end_time']} ({self.studio_timezone})",
            f"Session Type: {booking.get('session_type') or 'Photography Session'}",
        ]
        if booking.get("session_notes"):
            lines.append(f"Notes: {booking['session_notes']}")
        lines.extend(
            [
                "",
                "You can view this reservation anytime in 'My Bookings' on CaptureMoments.",
                "Thank you for choosing CaptureMoments.",
            ]
        )
        return {"subject": subject, "body": "\n".join(lines)}

    def _build_photographer_email(self, booking: Dict[str, Any]) -> Dict[str, str]:
        subject = f"New CaptureMoments Booking ({booking['booking_ref']})"
        lines = [
            f"Hello {booking['photographer_name']},",
            "",
            "A client has reserved one of your open photography slots:",
            "",
            f"Booking Reference: {booking['booking_ref']}",
            f"Client Name: {booking['client_name']}",
            f"Client Email: {booking['client_email']}",
            f"Client Phone: {booking.get('client_phone') or 'Not provided'}",
            f"Date: {booking['slot_date']}",
            f"Time: {booking['start_time']} - {booking['end_time']} ({self.studio_timezone})",
            f"Session Type: {booking.get('session_type') or 'Photography Session'}",
        ]
        if booking.get("session_notes"):
            lines.append(f"Client Notes: {booking['session_notes']}")
        lines.extend(["", "CaptureMoments Studio Schedule"])
        return {"subject": subject, "body": "\n".join(lines)}

    def _find_sns_subscription(self, email: str) -> Optional[Dict[str, Any]]:
        if not self.sns_topic_arn:
            return None
        sns = self._get_sns()
        next_token = None
        target = email.strip().lower()
        while True:
            kwargs: Dict[str, Any] = {"TopicArn": self.sns_topic_arn}
            if next_token:
                kwargs["NextToken"] = next_token
            resp = sns.list_subscriptions_by_topic(**kwargs)
            for sub in resp.get("Subscriptions", []):
                if (
                    sub.get("Protocol") == "email"
                    and (sub.get("Endpoint") or "").strip().lower() == target
                ):
                    return sub
            next_token = resp.get("NextToken")
            if not next_token:
                break
        return None

    def _ensure_filter_policy(self, subscription_arn: str, email: str) -> None:
        if not subscription_arn or subscription_arn == "PendingConfirmation":
            return
        sns = self._get_sns()
        desired_policy = json.dumps({"recipient_email": [email.strip().lower()]})
        try:
            attrs = sns.get_subscription_attributes(SubscriptionArn=subscription_arn).get(
                "Attributes", {}
            )
            if (
                attrs.get("FilterPolicy") != desired_policy
                or attrs.get("FilterPolicyScope") != "MessageAttributes"
            ):
                sns.set_subscription_attributes(
                    SubscriptionArn=subscription_arn,
                    AttributeName="FilterPolicyScope",
                    AttributeValue="MessageAttributes",
                )
                sns.set_subscription_attributes(
                    SubscriptionArn=subscription_arn,
                    AttributeName="FilterPolicy",
                    AttributeValue=desired_policy,
                )
        except (ClientError, BotoCoreError) as exc:
            self.reporter.log_event(
                "warning",
                "sns_filter_policy_check_failed",
                "Could not verify SNS subscription filter policy",
                {"recipient": mask_email(email), "error": str(exc)},
            )

    def subscribe_email(self, email: str, recipient_role: str = "client") -> Dict[str, Any]:
        """Start or refresh the email subscription confirmation flow."""
        clean_email = email.strip().lower()
        if self.is_local():
            result = {
                "status": "local_pending",
                "subscription_arn": f"local:pending:{clean_email}",
                "mode": "local_simulated",
                "message": (
                    f"Simulated Email (Local Mode): A subscription confirmation notice for {clean_email} "
                    "was logged in the Local Email Outbox."
                ),
            }
            self.store.record_local_email(
                recipient_email=clean_email,
                recipient_role=recipient_role,
                email_kind="subscription_confirmation",
                subject="[SIMULATED] Confirm your CaptureMoments email alerts",
                body=(
                    f"Simulated Email (Local Mode) for {clean_email}.\n\n"
                    "In AWS Mode, Amazon SNS sends a 'Confirm subscription' email here so only your "
                    "chosen bookings are delivered to your inbox."
                ),
            )
            self.store.update_recipient_subscription(
                email=clean_email,
                role=recipient_role,
                status="local_pending",
                subscription_arn=result["subscription_arn"],
            )
            return result

        if not self.sns_topic_arn:
            return {
                "status": "error",
                "subscription_arn": "",
                "mode": "aws_sns",
                "message": "SNS_TOPIC_ARN is not configured on the server yet.",
            }

        try:
            existing = self._find_sns_subscription(clean_email)
            if existing:
                sub_arn = existing.get("SubscriptionArn", "")
                if sub_arn and sub_arn != "PendingConfirmation":
                    self._ensure_filter_policy(sub_arn, clean_email)
                    self.store.update_recipient_subscription(
                        email=clean_email,
                        role=recipient_role,
                        status="confirmed",
                        subscription_arn=sub_arn,
                    )
                    return {
                        "status": "confirmed",
                        "subscription_arn": sub_arn,
                        "mode": "aws_sns",
                        "message": f"AWS SNS email notifications are already confirmed for {clean_email}.",
                    }
                self.store.update_recipient_subscription(
                    email=clean_email,
                    role=recipient_role,
                    status="pending",
                    subscription_arn="PendingConfirmation",
                )
                return {
                    "status": "pending",
                    "subscription_arn": "PendingConfirmation",
                    "mode": "aws_sns",
                    "message": (
                        f"Amazon SNS confirmation email was sent to {clean_email}. "
                        "Please open that email and click 'Confirm subscription'."
                    ),
                }

            sns = self._get_sns()
            resp = sns.subscribe(
                TopicArn=self.sns_topic_arn,
                Protocol="email",
                Endpoint=clean_email,
                Attributes={
                    "FilterPolicy": json.dumps({"recipient_email": [clean_email]}),
                    "FilterPolicyScope": "MessageAttributes",
                },
                ReturnSubscriptionArn=True,
            )
            sub_arn = resp.get("SubscriptionArn", "PendingConfirmation")
            status = "confirmed" if sub_arn.startswith("arn:aws:sns:") else "pending"
            self.store.update_recipient_subscription(
                email=clean_email,
                role=recipient_role,
                status=status,
                subscription_arn=sub_arn,
            )
            return {
                "status": status,
                "subscription_arn": sub_arn,
                "mode": "aws_sns",
                "message": (
                    f"Amazon SNS sent a confirmation email to {clean_email}. "
                    "Click 'Confirm subscription' in your inbox to receive booking notifications."
                ),
            }
        except (ClientError, BotoCoreError) as exc:
            self.reporter.log_event(
                "error",
                "sns_subscribe_failed",
                f"Failed to subscribe {mask_email(clean_email)} to SNS topic",
                {"recipient": mask_email(clean_email), "error": str(exc)},
            )
            return {
                "status": "error",
                "subscription_arn": "",
                "mode": "aws_sns",
                "message": f"Could not send SNS subscription confirmation: {exc}",
            }

    def refresh_subscription_status(
        self, email: str, recipient_role: str = "client"
    ) -> Dict[str, Any]:
        """Refresh a recipient's email subscription confirmation status."""
        clean_email = email.strip().lower()
        if self.is_local():
            self.store.update_recipient_subscription(
                email=clean_email,
                role=recipient_role,
                status="local_confirmed",
                subscription_arn=f"local:confirmed:{clean_email}",
            )
            return {
                "status": "local_confirmed",
                "mode": "local_simulated",
                "message": f"Simulated Email (Local Mode): Subscription marked confirmed for {clean_email}.",
            }

        if not self.sns_topic_arn:
            return {
                "status": "error",
                "mode": "aws_sns",
                "message": "SNS_TOPIC_ARN is not configured.",
            }

        try:
            existing = self._find_sns_subscription(clean_email)
            if not existing:
                self.store.update_recipient_subscription(
                    email=clean_email,
                    role=recipient_role,
                    status="not_subscribed",
                    subscription_arn="",
                )
                return {
                    "status": "not_subscribed",
                    "mode": "aws_sns",
                    "message": f"{clean_email} is not subscribed to booking alerts yet.",
                }
            sub_arn = existing.get("SubscriptionArn", "")
            if sub_arn and sub_arn != "PendingConfirmation":
                self._ensure_filter_policy(sub_arn, clean_email)
                self.store.update_recipient_subscription(
                    email=clean_email,
                    role=recipient_role,
                    status="confirmed",
                    subscription_arn=sub_arn,
                )
                return {
                    "status": "confirmed",
                    "mode": "aws_sns",
                    "message": f"Confirmed! {clean_email} is active on Amazon SNS.",
                }
            self.store.update_recipient_subscription(
                email=clean_email,
                role=recipient_role,
                status="pending",
                subscription_arn="PendingConfirmation",
            )
            return {
                "status": "pending",
                "mode": "aws_sns",
                "message": f"Still waiting for {clean_email} to click 'Confirm subscription' in the AWS email.",
            }
        except (ClientError, BotoCoreError) as exc:
            self.reporter.log_event(
                "error",
                "sns_status_check_failed",
                f"Failed to check SNS subscription for {mask_email(clean_email)}",
                {"recipient": mask_email(clean_email), "error": str(exc)},
            )
            return {
                "status": "error",
                "mode": "aws_sns",
                "message": f"Error checking AWS SNS status: {exc}",
            }

    def _send_sns_to_recipient(
        self,
        recipient_email: str,
        recipient_role: str,
        subject: str,
        body: str,
    ) -> Dict[str, Any]:
        clean_email = recipient_email.strip().lower()
        if not self.sns_topic_arn:
            return {
                "recipient": clean_email,
                "role": recipient_role,
                "status": "failed",
                "error": "SNS_TOPIC_ARN is not configured.",
                "timestamp": _utc_now_iso(),
            }
        try:
            existing = self._find_sns_subscription(clean_email)
            if not existing:
                sub_res = self.subscribe_email(clean_email, recipient_role=recipient_role)
                return {
                    "recipient": clean_email,
                    "role": recipient_role,
                    "status": "failed",
                    "error": f"Recipient not yet confirmed in AWS SNS. {sub_res.get('message', '')}",
                    "timestamp": _utc_now_iso(),
                }
            sub_arn = existing.get("SubscriptionArn", "")
            if not sub_arn or sub_arn == "PendingConfirmation":
                return {
                    "recipient": clean_email,
                    "role": recipient_role,
                    "status": "failed",
                    "error": (
                        f"Awaiting SNS email confirmation click from {clean_email} "
                        "(SubscriptionArn is PendingConfirmation)."
                    ),
                    "timestamp": _utc_now_iso(),
                }

            self._ensure_filter_policy(sub_arn, clean_email)
            sns = self._get_sns()
            resp = sns.publish(
                TopicArn=self.sns_topic_arn,
                Subject=subject[:100],
                Message=body,
                MessageAttributes={
                    "recipient_email": {
                        "DataType": "String",
                        "StringValue": clean_email,
                    }
                },
            )
            return {
                "recipient": clean_email,
                "role": recipient_role,
                "status": "sent_to_sns",
                "message_id": resp.get("MessageId", ""),
                "timestamp": _utc_now_iso(),
            }
        except (ClientError, BotoCoreError, Exception) as exc:
            return {
                "recipient": clean_email,
                "role": recipient_role,
                "status": "failed",
                "error": str(exc),
                "timestamp": _utc_now_iso(),
            }

    def send_booking_notifications(self, booking: Dict[str, Any]) -> Dict[str, Any]:
        """Send booking notifications to ONLY the booked client and photographer."""
        client_msg = self._build_client_email(booking)
        photographer_msg = self._build_photographer_email(booking)

        deliveries: List[Dict[str, Any]] = []
        if self.is_local():
            try:
                self.store.record_local_email(
                    recipient_email=booking["client_email"],
                    recipient_role="client",
                    email_kind="booking_confirmation",
                    subject=f"[SIMULATED] {client_msg['subject']}",
                    body=f"[Simulated Email - Local Mode]\n\n{client_msg['body']}",
                    booking_id=booking["booking_id"],
                )
                deliveries.append(
                    {
                        "recipient": booking["client_email"],
                        "role": "client",
                        "status": "simulated",
                        "timestamp": _utc_now_iso(),
                    }
                )
                self.store.record_local_email(
                    recipient_email=booking["photographer_email"],
                    recipient_role="photographer",
                    email_kind="booking_confirmation",
                    subject=f"[SIMULATED] {photographer_msg['subject']}",
                    body=f"[Simulated Email - Local Mode]\n\n{photographer_msg['body']}",
                    booking_id=booking["booking_id"],
                )
                deliveries.append(
                    {
                        "recipient": booking["photographer_email"],
                        "role": "photographer",
                        "status": "simulated",
                        "timestamp": _utc_now_iso(),
                    }
                )
                overall_status = "simulated"
            except Exception as exc:
                deliveries.append(
                    {
                        "recipient": booking["client_email"],
                        "role": "client",
                        "status": "failed",
                        "error": str(exc),
                        "timestamp": _utc_now_iso(),
                    }
                )
                overall_status = "failed"
        else:
            client_res = self._send_sns_to_recipient(
                booking["client_email"],
                "client",
                client_msg["subject"],
                client_msg["body"],
            )
            photog_res = self._send_sns_to_recipient(
                booking["photographer_email"],
                "photographer",
                photographer_msg["subject"],
                photographer_msg["body"],
            )
            deliveries = [client_res, photog_res]
            statuses = {d["status"] for d in deliveries}
            if statuses == {"sent_to_sns"}:
                overall_status = "sent"
            elif "sent_to_sns" in statuses:
                overall_status = "partial"
            else:
                overall_status = "failed"

        sanitized_log_deliveries = [
            {
                "role": d["role"],
                "recipient": mask_email(d["recipient"]),
                "status": d["status"],
                "error": d.get("error", ""),
            }
            for d in deliveries
        ]

        if overall_status in ("failed", "partial"):
            self.reporter.log_event(
                "error",
                "booking_notification_failed",
                f"Notification {overall_status} for booking {booking['booking_ref']}",
                {"booking_id": booking["booking_id"], "deliveries": sanitized_log_deliveries},
            )
            self.reporter.record_metric("NotificationFailed", 1.0)
        else:
            self.reporter.log_event(
                "info",
                "booking_notification_dispatched",
                f"Notification {overall_status} for booking {booking['booking_ref']}",
                {"booking_id": booking["booking_id"], "overall_status": overall_status},
            )

        existing_attempts = int(booking.get("notification_attempts") or 0)
        summary = {
            "mode": "local_simulated" if self.is_local() else "aws_sns",
            "attempts": existing_attempts + 1,
            "last_attempt_at": _utc_now_iso(),
            "deliveries": deliveries,
        }
        self.store.update_booking_notification(
            booking_id=booking["booking_id"],
            notification_status=overall_status,
            notification_log=json.dumps(summary),
            notification_attempts=existing_attempts + 1,
        )
        return {"status": overall_status, "summary": summary}


# =============================================================================
# 6. DEMO SEEDING & REPEATABLE MEDIA/SCHEMA MIGRATION
# =============================================================================


def _build_default_equipment(
    camera_model: str,
    camera_preset: str,
    camera_specs: str,
    camera_usage: str,
    lens_1: str,
    lens_1_specs: str,
    lens_1_usage: str,
    lens_2: str = "",
    lens_2_specs: str = "",
    lens_2_usage: str = "",
    still_image: str = "/media/images/marcus-cover.jpg",
) -> List[Dict[str, Any]]:
    items = [
        {
            "id": "cam-1",
            "kind": "camera",
            "model": camera_model,
            "specs": camera_specs,
            "usage": camera_usage,
            "viewer_type": "3d_model",
            "model_preset": camera_preset,
            "image_url": "",
        },
        {
            "id": "lens-1",
            "kind": "lens",
            "model": lens_1,
            "specs": lens_1_specs,
            "usage": lens_1_usage,
            "viewer_type": "3d_model",
            "model_preset": "zoom_lens" if "–" in lens_1 or "-" in lens_1 else "prime_lens",
            "image_url": "",
        },
    ]
    if lens_2:
        items.append(
            {
                "id": "lens-2",
                "kind": "lens",
                "model": lens_2,
                "specs": lens_2_specs,
                "usage": lens_2_usage,
                "viewer_type": "still",
                "model_preset": "",
                "image_url": still_image,
            }
        )
    return items


def get_demo_photographers() -> List[Dict[str, Any]]:
    """12 distinct fictional photographers across Indian cities and specialties."""
    return [
        {
            "photographer_id": "ph-ananya-rao",
            "name": "Ananya Rao",
            "email": "ananya.rao.notify@example.com",
            "public_email": "hello.ananya@example.com",
            "public_phone": "+91 98450 11223",
            "city": "Bengaluru",
            "experience_years": 8,
            "tagline": "Warm, unscripted editorial storytelling for weddings and couples.",
            "bio": (
                "With eight years documenting intimate ceremonies across South India, "
                "Ananya blends quiet documentary patience with timeless film-inspired tones "
                "and golden-hour light."
            ),
            "specialties": ["Weddings", "Couples", "Editorial"],
            "session_rate": "₹12,500 / session",
            "session_duration_minutes": 120,
            "camera_model": "Canon EOS R6 Mark II",
            "lenses": ["24–70mm f/2.8", "85mm f/1.8"],
            "gear_note": (
                "Uses the 24–70mm f/2.8 for wide courtyard ceremonies and switches to the "
                "85mm f/1.8 for intimate golden-hour portraits."
            ),
            "equipment": _build_default_equipment(
                "Canon EOS R6 Mark II",
                "mirrorless",
                "24.2MP Full-Frame · Dual Pixel AF II · 5-Axis IBIS",
                "Primary ceremony and natural-light couple body.",
                "RF 24–70mm f/2.8 L IS USM",
                "24–70mm · f/2.8 constant · 0.21m min focus",
                "Wide courtyard processions, family groups, and reception storytelling.",
                "RF 85mm f/1.8 Macro IS STM",
                "85mm · f/1.8 · 0.5x close-focus",
                "Golden-hour bridal portraits and heirloom ring details.",
                "/media/images/ananya-2.jpg",
            ),
            "cover_image": "/media/images/ananya-cover.jpg",
            "portfolio_images": [
                {
                    "url": "/media/images/ananya-1.jpg",
                    "caption": "Courtyard vows in soft late-afternoon light",
                    "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)",
                },
                {
                    "url": "/media/images/ananya-2.jpg",
                    "caption": "Intimate reception portraits and heirloom details",
                    "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)",
                },
            ],
            "shoots": [
                {
                    "shoot_id": "shoot-ananya-courtyard",
                    "title": "Heritage Courtyard Vows",
                    "shoot_date": "2026-11-18",
                    "location": "Bengaluru, Karnataka",
                    "story": "An intimate twilight ceremony framed beneath sandstone pillars and warm string lights.",
                    "cover_image": "/media/images/ananya-1.jpg",
                    "published": True,
                    "samples": [
                        {"url": "/media/images/ananya-1.jpg", "caption": "First dance beneath evening lights", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"},
                        {"url": "/media/images/ananya-cover.jpg", "caption": "Quiet pre-ceremony bridal pause", "credit": "Photo via Openverse / Flickr (CC BY)"},
                    ],
                },
                {
                    "shoot_id": "shoot-ananya-heirloom",
                    "title": "Ivory & Crimson Bridal Editorial",
                    "shoot_date": "2026-09-24",
                    "location": "Mysuru, Karnataka",
                    "story": "Unscripted afternoon portraits celebrating silk textures, floral bouquets, and quiet family warmth.",
                    "cover_image": "/media/images/ananya-2.jpg",
                    "published": True,
                    "samples": [
                        {"url": "/media/images/ananya-2.jpg", "caption": "Handcrafted floral bouquet detail", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"},
                        {"url": "/media/images/hero-editorial.jpg", "caption": "Glasshouse conservatory couple portrait", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"},
                    ],
                },
            ],
            "career_highlight_shoot_id": "shoot-ananya-heirloom",
            "career_highlight_reason": "Chosen for its natural interplay of soft conservatory daylight and unhurried emotional pacing.",
            "is_active": True,
        },
        {
            "photographer_id": "ph-marcus-vance",
            "name": "Marcus Vance",
            "email": "marcus.vance.notify@example.com",
            "public_email": "studio.marcus@example.com",
            "public_phone": "+91 98201 33445",
            "city": "Mumbai",
            "experience_years": 10,
            "tagline": "Sculpted studio portraits and expressive creative headshots.",
            "bio": (
                "Trained in classic medium-format portraiture, Marcus works out of a sunlit "
                "Bandra studio creating calm, honest portraits for artists, founders, and performers."
            ),
            "specialties": ["Portraits", "Headshots", "Fine Art"],
            "session_rate": "₹6,500 / session",
            "session_duration_minutes": 90,
            "camera_model": "Fujifilm GFX 100S",
            "lenses": ["110mm f/2", "55mm f/1.7"],
            "gear_note": (
                "Shoots medium-format studio portraits on the 110mm f/2 for crisp eye detail "
                "and uses the 55mm f/1.7 for environmental creative headshots."
            ),
            "equipment": _build_default_equipment(
                "Fujifilm GFX 100S",
                "medium_format",
                "102MP Medium Format · 16-bit RAW · Studio Tethered",
                "Main studio portrait system for high-resolution tonal depth.",
                "GF 110mm f/2 R LM WR",
                "110mm (87mm eq.) · f/2.0 · 9-blade iris",
                "Head-and-shoulders fine-art portraits with painterly falloff.",
                "GF 55mm f/1.7 R WR",
                "55mm (44mm eq.) · f/1.7 · weather sealed",
                "Environmental studio portraits and seated founder sessions.",
                "/media/images/marcus-1.jpg",
            ),
            "cover_image": "/media/images/marcus-cover.jpg",
            "portfolio_images": [
                {
                    "url": "/media/images/marcus-1.jpg",
                    "caption": "Natural window-lit creative founder portrait",
                    "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)",
                },
                {
                    "url": "/media/images/marcus-2.jpg",
                    "caption": "Warm key-light editorial fashion session",
                    "credit": "Photo via Openverse / Flickr (CC BY-SA)",
                },
            ],
            "shoots": [
                {
                    "shoot_id": "shoot-marcus-bandra",
                    "title": "Bandra Daylight Headshots",
                    "shoot_date": "2026-11-10",
                    "location": "Mumbai, Maharashtra",
                    "story": "Tethered softbox and window-light portrait series for independent architects and founders.",
                    "cover_image": "/media/images/marcus-1.jpg",
                    "published": True,
                    "samples": [
                        {"url": "/media/images/marcus-1.jpg", "caption": "Studio lighting setup with tethered preview", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"},
                        {"url": "/media/images/marcus-cover.jpg", "caption": "Dual-strobe dramatic studio self-study", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"},
                    ],
                },
                {
                    "shoot_id": "shoot-marcus-monograph",
                    "title": "Monograph Portrait Study",
                    "shoot_date": "2026-08-19",
                    "location": "Mumbai, Maharashtra",
                    "story": "Medium-format character study balancing sculpted shadow contrast with vibrant textiles.",
                    "cover_image": "/media/images/marcus-2.jpg",
                    "published": True,
                    "samples": [
                        {"url": "/media/images/marcus-2.jpg", "caption": "Vibrant runway & textile portrait frame", "credit": "Photo via Openverse / Flickr (CC BY-SA)"},
                    ],
                },
            ],
            "career_highlight_shoot_id": "shoot-marcus-monograph",
            "career_highlight_reason": "Selected as a career highlight for its medium-format color separation and poised subject presence.",
            "is_active": True,
        },
        {
            "photographer_id": "ph-dev-kapoor",
            "name": "Dev Kapoor",
            "email": "dev.kapoor.notify@example.com",
            "public_email": "bookings.dev@example.com",
            "public_phone": "+91 98112 55667",
            "city": "New Delhi",
            "experience_years": 7,
            "tagline": "Atmospheric coverage for cultural evenings, concerts, and milestone events.",
            "bio": (
                "Dev captures the energy and quiet in-between moments of evening gatherings, "
                "live acoustic performances, and milestone family celebrations."
            ),
            "specialties": ["Events", "Celebrations", "Stage"],
            "session_rate": "₹9,500 / session",
            "session_duration_minutes": 90,
            "camera_model": "Sony α7 IV",
            "lenses": ["24mm f/1.4 GM", "70–200mm f/2.8 GM"],
            "gear_note": (
                "Relies on the fast 24mm f/1.4 in candlelit evening gatherings and reaches with "
                "the 70–200mm f/2.8 from the wings during live stage performances."
            ),
            "equipment": _build_default_equipment(
                "Sony α7 IV",
                "mirrorless",
                "33MP Full-Frame · Silent Shutter · Dual-Gain ISO",
                "Low-light event body for silent concert and candlelit dinner coverage.",
                "FE 24mm f/1.4 GM",
                "24mm · f/1.4 · 11-blade aperture",
                "Wide room atmosphere, candlelit tables, and intimate crowd energy.",
                "FE 70–200mm f/2.8 GM II",
                "70–200mm · f/2.8 · Optical OSS",
                "Stage expressions and acoustic musicians from off-stage wings.",
                "/media/images/dev-2.jpg",
            ),
            "cover_image": "/media/images/dev-cover.jpg",
            "portfolio_images": [
                {
                    "url": "/media/images/dev-1.jpg",
                    "caption": "Candlelit table toasts and evening celebration glow",
                    "credit": "Photo via Openverse / Flickr (CC BY-SA)",
                },
                {
                    "url": "/media/images/dev-2.jpg",
                    "caption": "Live stage performance under warm concert lights",
                    "credit": "Photo via Openverse / Flickr (CC BY)",
                },
            ],
            "shoots": [
                {
                    "shoot_id": "shoot-dev-candlelight",
                    "title": "Candlelit Celebration Table",
                    "shoot_date": "2026-11-05",
                    "location": "New Delhi",
                    "story": "Available-light evening gathering photographed purely by candle and table glow.",
                    "cover_image": "/media/images/dev-1.jpg",
                    "published": True,
                    "samples": [
                        {"url": "/media/images/dev-1.jpg", "caption": "Birthday candles and warm table laughter", "credit": "Photo via Openverse / Flickr (CC BY-SA)"},
                    ],
                },
                {
                    "shoot_id": "shoot-dev-stage",
                    "title": "Indie Acoustic Stage Night",
                    "shoot_date": "2026-09-12",
                    "location": "Gurugram, NCR",
                    "story": "Live music documentary tracking soundcheck through the encore under stage spotlights.",
                    "cover_image": "/media/images/dev-2.jpg",
                    "published": True,
                    "samples": [
                        {"url": "/media/images/dev-2.jpg", "caption": "Lead guitar and drums during final encore", "credit": "Photo via Openverse / Flickr (CC BY)"},
                    ],
                },
            ],
            "career_highlight_shoot_id": "shoot-dev-stage",
            "career_highlight_reason": "Highlights Dev's ability to freeze dynamic live stage motion without flash.",
            "is_active": True,
        },
        {
            "photographer_id": "ph-samarth-mehta",
            "name": "Samarth Mehta",
            "email": "samarth.mehta.notify@example.com",
            "public_email": "samarth.doc@example.com",
            "public_phone": "+91 97654 77889",
            "city": "Pune",
            "experience_years": 9,
            "tagline": "Unscripted documentary walks, family stories, and quiet everyday milestones.",
            "bio": (
                "Working exclusively with available daylight and compact rangefinder optics, "
                "Samarth crafts honest documentary photo essays for families, graduates, and creatives."
            ),
            "specialties": ["Documentary", "Family", "Lifestyle"],
            "session_rate": "₹7,000 / session",
            "session_duration_minutes": 90,
            "camera_model": "Leica M11",
            "lenses": ["35mm f/1.4 Summilux", "50mm f/2 Summicron"],
            "gear_note": (
                "Uses the 35mm f/1.4 Summilux to capture full-scene environment and movement, "
                "switching to the 50mm f/2 Summicron for quiet, candid human expressions."
            ),
            "equipment": _build_default_equipment(
                "Leica M11",
                "rangefinder",
                "60MP Full-Frame Rangefinder · Brass Top Plate",
                "Discreet rangefinder body for unposed family and street documentary walks.",
                "Summilux-M 35mm f/1.4 ASPH",
                "35mm · f/1.4 · manual focus tab",
                "Environmental storytelling along trails, neighborhoods, and homes.",
                "Summicron-M 50mm f/2",
                "50mm · f/2.0 · compact classic rendering",
                "Natural-perspective candid portraits with gentle micro-contrast.",
                "/media/images/elena-1.jpg",
            ),
            "cover_image": "/media/images/elena-1.jpg",
            "portfolio_images": [
                {
                    "url": "/media/images/elena-1.jpg",
                    "caption": "Golden-hour family walk along sunlit woodland trails",
                    "credit": "Photo via Wikimedia Commons (CC BY 2.0)",
                },
                {
                    "url": "/media/images/hero-editorial.jpg",
                    "caption": "Quiet conservatory documentary portrait in soft daylight",
                    "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)",
                },
            ],
            "shoots": [
                {
                    "shoot_id": "shoot-samarth-trail",
                    "title": "Autumn Woodland Family Walk",
                    "shoot_date": "2026-11-15",
                    "location": "Pune, Maharashtra",
                    "story": "An unhurried Sunday morning walk following parent and child through golden leaf trails.",
                    "cover_image": "/media/images/elena-1.jpg",
                    "published": True,
                    "samples": [
                        {"url": "/media/images/elena-1.jpg", "caption": "Morning light filtering through autumn trees", "credit": "Photo via Wikimedia Commons (CC BY 2.0)"},
                    ],
                },
            ],
            "career_highlight_shoot_id": "shoot-samarth-trail",
            "career_highlight_reason": "Embodies Samarth's quiet observational documentary approach with zero posed direction.",
            "is_active": True,
        },
        {
            "photographer_id": "ph-nisha-kulkarni",
            "name": "Nisha Kulkarni",
            "email": "nisha.kulkarni.notify@example.com",
            "public_email": "nisha.campus@example.com",
            "public_phone": "+91 98224 66110",
            "city": "Manipal",
            "experience_years": 5,
            "tagline": "Sunlit graduation portraits, convocation stories, and campus milestones.",
            "bio": (
                "Nisha helps graduating students and their families preserve convocation day "
                "with relaxed campus walks, candid group frames, and timeless portraits."
            ),
            "specialties": ["Graduation", "Campus", "Portraits"],
            "session_rate": "₹5,500 / session",
            "session_duration_minutes": 60,
            "camera_model": "Nikon Z6 III",
            "lenses": ["35mm f/1.8 S", "85mm f/1.8 S"],
            "gear_note": (
                "Uses the 35mm f/1.8 for celebratory family frames on campus steps and switches "
                "to the 85mm f/1.8 for classic cap-and-gown portraits."
            ),
            "equipment": _build_default_equipment(
                "Nikon Z6 III",
                "mirrorless",
                "24.5MP Partially Stacked · 120fps Pre-Release",
                "Fast outdoor portrait body for candid convocation celebrations.",
                "NIKKOR Z 35mm f/1.8 S",
                "35mm · f/1.8 · S-Line optics",
                "Family group hugs, campus walkways, and wide architectural context.",
                "NIKKOR Z 85mm f/1.8 S",
                "85mm · f/1.8 · creamy background separation",
                "Individual graduation headshots and cap-and-gown portraits.",
                "/media/images/elena-cover.jpg",
            ),
            "cover_image": "/media/images/elena-cover.jpg",
            "portfolio_images": [
                {
                    "url": "/media/images/elena-cover.jpg",
                    "caption": "Convocation afternoon with family and friends",
                    "credit": "Photo via Openverse / Flickr (CC BY)",
                },
                {
                    "url": "/media/images/elena-2.jpg",
                    "caption": "Milestone portraits on sunlit campus stone steps",
                    "credit": "CaptureMoments Studio Placeholder",
                },
            ],
            "shoots": [
                {
                    "shoot_id": "shoot-nisha-convocation",
                    "title": "Class of 2026 Convocation Afternoon",
                    "shoot_date": "2026-10-28",
                    "location": "Manipal, Karnataka",
                    "story": "Proud families and graduates celebrating outside the main marquee after ceremony.",
                    "cover_image": "/media/images/elena-cover.jpg",
                    "published": True,
                    "samples": [
                        {"url": "/media/images/elena-cover.jpg", "caption": "Post-ceremony family portrait under marquee", "credit": "Photo via Openverse / Flickr (CC BY)"},
                    ],
                },
            ],
            "career_highlight_shoot_id": "shoot-nisha-convocation",
            "career_highlight_reason": "Captures genuine family pride on graduation day in natural afternoon shade.",
            "is_active": True,
        },
        {
            "photographer_id": "ph-arjun-menon",
            "name": "Arjun Menon",
            "email": "arjun.menon.notify@example.com",
            "public_email": "arjun.weddings@example.com",
            "public_phone": "+91 98470 22331",
            "city": "Kochi",
            "experience_years": 9,
            "tagline": "Coastal weddings, backwater elopements, and editorial couple stories.",
            "bio": (
                "Based in Fort Kochi, Arjun documents monsoon and coastal weddings with rich "
                "warm tones and relaxed documentary pacing."
            ),
            "specialties": ["Weddings", "Documentary", "Couples"],
            "session_rate": "₹14,000 / session",
            "session_duration_minutes": 120,
            "camera_model": "Canon EOS R5",
            "lenses": ["50mm f/1.2 L", "24–70mm f/2.8 L"],
            "gear_note": "Pairs the 50mm f/1.2 L for airy coastal portraits with the 24–70mm f/2.8 for ceremonies.",
            "equipment": _build_default_equipment(
                "Canon EOS R5",
                "mirrorless",
                "45MP Full-Frame · Weather Sealed · 8-Stop IBIS",
                "Weather-sealed wedding body built for coastal humidity and evening receptions.",
                "RF 50mm f/1.2 L USM",
                "50mm · f/1.2 · 10-blade aperture",
                "Signature coastal couple portraits and soft backlit vows.",
                "RF 24–70mm f/2.8 L IS USM",
                "24–70mm · f/2.8",
                "Fast ceremony and processional coverage.",
                "/media/images/hero-editorial.jpg",
            ),
            "cover_image": "/media/images/hero-editorial.jpg",
            "portfolio_images": [
                {"url": "/media/images/hero-editorial.jpg", "caption": "Conservatory couple embrace in soft daylight", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"},
                {"url": "/media/images/ananya-1.jpg", "caption": "Evening reception celebration", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"},
            ],
            "shoots": [
                {
                    "shoot_id": "shoot-arjun-conservatory",
                    "title": "Fort Kochi Glasshouse Vows",
                    "shoot_date": "2026-11-02",
                    "location": "Kochi, Kerala",
                    "story": "An intimate afternoon ceremony inside a heritage botanical conservatory.",
                    "cover_image": "/media/images/hero-editorial.jpg",
                    "published": True,
                    "samples": [{"url": "/media/images/hero-editorial.jpg", "caption": "Quiet conservatory embrace", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"}],
                }
            ],
            "career_highlight_shoot_id": "shoot-arjun-conservatory",
            "career_highlight_reason": "Selected for its diffused glasshouse light and timeless monochrome-ready contrast.",
            "is_active": True,
        },
        {
            "photographer_id": "ph-riya-chatterjee",
            "name": "Riya Chatterjee",
            "email": "riya.chatterjee.notify@example.com",
            "public_email": "riya.fashion@example.com",
            "public_phone": "+91 98300 44552",
            "city": "Kolkata",
            "experience_years": 6,
            "tagline": "Editorial fashion lookbooks, handloom campaigns, and studio portraits.",
            "bio": (
                "Riya collaborates with independent Indian textile designers and magazines to craft "
                "luminous editorial fashion stories."
            ),
            "specialties": ["Fashion", "Editorial", "Portraits"],
            "session_rate": "₹11,000 / session",
            "session_duration_minutes": 120,
            "camera_model": "Sony α7R V",
            "lenses": ["50mm f/1.2 GM", "85mm f/1.4 GM"],
            "gear_note": "Uses 61MP resolution and the 50mm f/1.2 GM to preserve intricate handloom weave detail.",
            "equipment": _build_default_equipment(
                "Sony α7R V",
                "mirrorless",
                "61MP Full-Frame · AI Subject AF · 4-Axis LCD",
                "High-resolution fashion body for editorial lookbooks and magazine spreads.",
                "FE 50mm f/1.2 GM",
                "50mm · f/1.2 · XD Linear AF",
                "Full-length fashion movement and natural studio drape.",
                "FE 85mm f/1.4 GM",
                "85mm · f/1.4",
                "Beauty close-ups and editorial cover portraits.",
                "/media/images/marcus-2.jpg",
            ),
            "cover_image": "/media/images/marcus-2.jpg",
            "portfolio_images": [
                {"url": "/media/images/marcus-2.jpg", "caption": "Vibrant textile lookbook runway study", "credit": "Photo via Openverse / Flickr (CC BY-SA)"},
                {"url": "/media/images/ananya-cover.jpg", "caption": "Traditional bridal couture portrait", "credit": "Photo via Openverse / Flickr (CC BY)"},
            ],
            "shoots": [
                {
                    "shoot_id": "shoot-riya-loom",
                    "title": "Summer Handloom Runway",
                    "shoot_date": "2026-10-14",
                    "location": "Kolkata, West Bengal",
                    "story": "Editorial campaign celebrating handwoven silhouettes and natural movement.",
                    "cover_image": "/media/images/marcus-2.jpg",
                    "published": True,
                    "samples": [{"url": "/media/images/marcus-2.jpg", "caption": "Runway motion in natural daylight", "credit": "Photo via Openverse / Flickr (CC BY-SA)"}],
                }
            ],
            "career_highlight_shoot_id": "shoot-riya-loom",
            "career_highlight_reason": "Featured for its vibrant textile color accuracy and effortless group choreography.",
            "is_active": True,
        },
        {
            "photographer_id": "ph-vikram-singhania",
            "name": "Vikram Singhania",
            "email": "vikram.singhania.notify@example.com",
            "public_email": "vikram.commercial@example.com",
            "public_phone": "+91 98290 77881",
            "city": "Jaipur",
            "experience_years": 11,
            "tagline": "Commercial hospitality campaigns, boutique interiors, and brand portraits.",
            "bio": (
                "Working across Rajasthan's heritage hotels and craft ateliers, Vikram delivers "
                "architectural precision and warm commercial brand photography."
            ),
            "specialties": ["Commercial", "Editorial", "Fine Art"],
            "session_rate": "₹15,000 / session",
            "session_duration_minutes": 150,
            "camera_model": "Hasselblad X2D 100C",
            "lenses": ["38mm f/2.5V", "90mm f/2.5V"],
            "gear_note": "Pairs medium-format dynamic range with leaf-shutter lenses for daylight-balanced interiors.",
            "equipment": _build_default_equipment(
                "Hasselblad X2D 100C",
                "medium_format",
                "100MP Medium Format · 1TB Internal SSD · 15-Stop DR",
                "Commercial hospitality and brand campaign body.",
                "XCD 2,5/38V",
                "38mm (30mm eq.) · f/2.5 · Leaf Shutter",
                "Boutique architecture, courtyards, and craft workshops.",
                "XCD 2,5/90V",
                "90mm (71mm eq.) · f/2.5",
                "Artisan portraits and product detail frames.",
                "/media/images/marcus-cover.jpg",
            ),
            "cover_image": "/media/images/marcus-cover.jpg",
            "portfolio_images": [
                {"url": "/media/images/marcus-cover.jpg", "caption": "Controlled studio lighting rig and portrait", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"},
                {"url": "/media/images/marcus-1.jpg", "caption": "Commercial founder studio session", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"},
            ],
            "shoots": [
                {
                    "shoot_id": "shoot-vikram-atelier",
                    "title": "Heritage Craft Studio Campaign",
                    "shoot_date": "2026-10-03",
                    "location": "Jaipur, Rajasthan",
                    "story": "Studio lighting study crafted for an independent design monograph.",
                    "cover_image": "/media/images/marcus-cover.jpg",
                    "published": True,
                    "samples": [{"url": "/media/images/marcus-cover.jpg", "caption": "Key-lit studio portrait", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"}],
                }
            ],
            "career_highlight_shoot_id": "shoot-vikram-atelier",
            "career_highlight_reason": "Demonstrates precise multi-strobe control and medium-format tonal depth.",
            "is_active": True,
        },
        {
            "photographer_id": "ph-kavita-deshmukh",
            "name": "Kavita Deshmukh",
            "email": "kavita.deshmukh.notify@example.com",
            "public_email": "kavita.family@example.com",
            "public_phone": "+91 98490 33229",
            "city": "Hyderabad",
            "experience_years": 6,
            "tagline": "Gentle family sessions, multi-generation gatherings, and lifestyle portraits.",
            "bio": (
                "Kavita creates relaxed at-home and garden sessions in Hyderabad where children "
                "and grandparents feel completely unhurried."
            ),
            "specialties": ["Family", "Lifestyle", "Portraits"],
            "session_rate": "₹6,000 / session",
            "session_duration_minutes": 75,
            "camera_model": "Nikon Z8",
            "lenses": ["50mm f/1.2 S", "24–120mm f/4 S"],
            "gear_note": "Uses the silent electronic shutter of the Z8 so kids never feel interrupted by camera clicks.",
            "equipment": _build_default_equipment(
                "Nikon Z8",
                "mirrorless",
                "45.7MP Stacked CMOS · Completely Silent Shutter",
                "Fast, silent family body for candid home and park sessions.",
                "NIKKOR Z 50mm f/1.2 S",
                "50mm · f/1.2 · S-Line",
                "Warm window-lit family portraits and natural skin tones.",
                "NIKKOR Z 24–120mm f/4 S",
                "24–120mm · f/4",
                "Multi-generation outdoor garden walks.",
                "/media/images/elena-1.jpg",
            ),
            "cover_image": "/media/images/elena-1.jpg",
            "portfolio_images": [
                {"url": "/media/images/elena-1.jpg", "caption": "Quiet morning trail walk", "credit": "Photo via Wikimedia Commons (CC BY 2.0)"},
            ],
            "shoots": [
                {
                    "shoot_id": "shoot-kavita-jubilee",
                    "title": "Jubilee Hills Morning Walk",
                    "shoot_date": "2026-10-20",
                    "location": "Hyderabad, Telangana",
                    "story": "Early-morning outdoor session capturing unscripted family warmth.",
                    "cover_image": "/media/images/elena-1.jpg",
                    "published": True,
                    "samples": [{"url": "/media/images/elena-1.jpg", "caption": "Sunlit path portrait", "credit": "Photo via Wikimedia Commons (CC BY 2.0)"}],
                }
            ],
            "career_highlight_shoot_id": "shoot-kavita-jubilee",
            "career_highlight_reason": "Selected for its natural morning backlight and calm family storytelling.",
            "is_active": True,
        },
        {
            "photographer_id": "ph-rohit-bhatia",
            "name": "Rohit Bhatia",
            "email": "rohit.bhatia.notify@example.com",
            "public_email": "rohit.events@example.com",
            "public_phone": "+91 98140 99882",
            "city": "Chandigarh",
            "experience_years": 7,
            "tagline": "Live conferences, cultural festivals, and dynamic stage event coverage.",
            "bio": (
                "Rohit covers campus festivals, corporate summits, and evening concerts across "
                "North India with fast turnaround and crisp stage framing."
            ),
            "specialties": ["Events", "Stage", "Commercial"],
            "session_rate": "₹8,500 / session",
            "session_duration_minutes": 90,
            "camera_model": "Sony α7 IV",
            "lenses": ["28–70mm f/2.8", "70–200mm f/2.8 GM"],
            "gear_note": "Switches between 28–70mm for crowd reactions and 70–200mm for keynote speakers.",
            "equipment": _build_default_equipment(
                "Sony α7 IV",
                "mirrorless",
                "33MP Full-Frame · 10fps Burst · Dual Card Slots",
                "Dependable event body with redundant dual-card recording.",
                "FE 70–200mm f/2.8 GM II",
                "70–200mm · f/2.8 · Optical OSS",
                "Crisp speaker and musician framing from auditorium aisles.",
                "28–70mm f/2.8 DG DN",
                "28–70mm · f/2.8",
                "Audience reactions and stage ambiance.",
                "/media/images/dev-2.jpg",
            ),
            "cover_image": "/media/images/dev-2.jpg",
            "portfolio_images": [
                {"url": "/media/images/dev-2.jpg", "caption": "Live concert stage under blue and amber wash", "credit": "Photo via Openverse / Flickr (CC BY)"},
            ],
            "shoots": [
                {
                    "shoot_id": "shoot-rohit-festival",
                    "title": "Autumn Auditorium Live",
                    "shoot_date": "2026-11-08",
                    "location": "Chandigarh",
                    "story": "Full evening concert and backstage documentary coverage.",
                    "cover_image": "/media/images/dev-2.jpg",
                    "published": True,
                    "samples": [{"url": "/media/images/dev-2.jpg", "caption": "Guitarist and drummer mid-set", "credit": "Photo via Openverse / Flickr (CC BY)"}],
                }
            ],
            "career_highlight_shoot_id": "shoot-rohit-festival",
            "career_highlight_reason": "Selected for clean stage color fidelity in challenging mixed concert lighting.",
            "is_active": True,
        },
        {
            "photographer_id": "ph-meera-subramanian",
            "name": "Meera Subramanian",
            "email": "meera.subramanian.notify@example.com",
            "public_email": "meera.heritage@example.com",
            "public_phone": "+91 98401 66773",
            "city": "Chennai",
            "experience_years": 8,
            "tagline": "Heritage bridal portraits, classical arts, and documentary essays.",
            "bio": (
                "Meera documents Mylapore cultural traditions, classical dance rehearsals, and "
                "intimate South Indian weddings with filmic restraint."
            ),
            "specialties": ["Documentary", "Weddings", "Portraits"],
            "session_rate": "₹10,500 / session",
            "session_duration_minutes": 120,
            "camera_model": "Fujifilm X-T5",
            "lenses": ["23mm f/1.4 R LM", "56mm f/1.2 R"],
            "gear_note": "Uses Fujifilm film simulations and compact primes for unobtrusive indoor temple and courtyard coverage.",
            "equipment": _build_default_equipment(
                "Fujifilm X-T5",
                "rangefinder",
                "40.2MP X-Trans · Mechanical Dials · Classic Film Tones",
                "Compact dial-driven camera for heritage and cultural documentary.",
                "XF 56mm f/1.2 R WR",
                "56mm (85mm eq.) · f/1.2",
                "Intimate bridal and classical dancer portraits.",
                "XF 23mm f/1.4 R LM WR",
                "23mm (35mm eq.) · f/1.4",
                "Temple courtyards and rehearsal storytelling.",
                "/media/images/ananya-cover.jpg",
            ),
            "cover_image": "/media/images/ananya-cover.jpg",
            "portfolio_images": [
                {"url": "/media/images/ananya-cover.jpg", "caption": "Quiet bridal reflection in traditional silk", "credit": "Photo via Openverse / Flickr (CC BY)"},
            ],
            "shoots": [
                {
                    "shoot_id": "shoot-meera-silk",
                    "title": "Mylapore Bridal Morning",
                    "shoot_date": "2026-10-25",
                    "location": "Chennai, Tamil Nadu",
                    "story": "Early-morning bridal preparation portrait series before the muhurtham.",
                    "cover_image": "/media/images/ananya-cover.jpg",
                    "published": True,
                    "samples": [{"url": "/media/images/ananya-cover.jpg", "caption": "Relaxed bridal portrait before ceremony", "credit": "Photo via Openverse / Flickr (CC BY)"}],
                }
            ],
            "career_highlight_shoot_id": "shoot-meera-silk",
            "career_highlight_reason": "A calm, unposed bridal moment reflecting Meera's signature documentary warmth.",
            "is_active": True,
        },
        {
            "photographer_id": "ph-tara-iyer",
            "name": "Tara Iyer",
            "email": "tara.iyer.notify@example.com",
            "public_email": "tara.commercial@example.com",
            "public_phone": "+91 98250 99114",
            "city": "Ahmedabad",
            "experience_years": 6,
            "tagline": "Commercial product storytelling, artisan florals, and studio branding.",
            "bio": (
                "Tara partners with independent studios and craft brands across Gujarat to photograph "
                "bespoke objects, floral artistry, and studio makers."
            ),
            "specialties": ["Commercial", "Fashion", "Fine Art"],
            "session_rate": "₹9,000 / session",
            "session_duration_minutes": 90,
            "camera_model": "Canon EOS R6 Mark II",
            "lenses": ["100mm f/2.8 L Macro", "35mm f/1.8 Macro"],
            "gear_note": "Uses true 1:1 macro optics for botanical, textile, and craft product campaigns.",
            "equipment": _build_default_equipment(
                "Canon EOS R6 Mark II",
                "mirrorless",
                "24.2MP Full-Frame · Focus Bracketing · Tethered",
                "Studio commercial and macro storytelling body.",
                "RF 100mm f/2.8 L Macro IS USM",
                "100mm · f/2.8 · 1.4x Magnification",
                "Artisan product details, jewelry, and botanical textures.",
                "RF 35mm f/1.8 Macro IS STM",
                "35mm · f/1.8",
                "Flat-lay studio setups and maker portraits.",
                "/media/images/ananya-2.jpg",
            ),
            "cover_image": "/media/images/ananya-2.jpg",
            "portfolio_images": [
                {"url": "/media/images/ananya-2.jpg", "caption": "Handcrafted artisan floral arrangement", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"},
            ],
            "shoots": [
                {
                    "shoot_id": "shoot-tara-botanical",
                    "title": "Artisan Bouquet Studio",
                    "shoot_date": "2026-10-10",
                    "location": "Ahmedabad, Gujarat",
                    "story": "Macro craft study highlighting handmade paper and silk floral textures.",
                    "cover_image": "/media/images/ananya-2.jpg",
                    "published": True,
                    "samples": [{"url": "/media/images/ananya-2.jpg", "caption": "Handcrafted floral detail", "credit": "Photo via Wikimedia Commons (CC BY-SA 4.0)"}],
                }
            ],
            "career_highlight_shoot_id": "shoot-tara-botanical",
            "career_highlight_reason": "Selected for its tactile macro clarity and warm cream-and-crimson palette.",
            "is_active": True,
        },
    ]


def _migrate_media_url(url: str) -> str:
    if not url:
        return url
    if url.startswith("/static/images/"):
        return "/media/images/" + url[len("/static/images/") :]
    if url.startswith("/static/uploads/"):
        return "/media/uploads/" + url[len("/static/uploads/") :]
    return url


def _seed_slots_for(store, photographer_id: str, templates: List[tuple], today: date) -> int:
    added = 0
    for offset_days, start_t, end_t, note in templates:
        target_date = (today + timedelta(days=offset_days)).strftime("%Y-%m-%d")
        try:
            store.add_slot(
                photographer_id=photographer_id,
                slot_date=target_date,
                start_time=start_t,
                end_time=end_t,
                status="available",
                notes=note,
            )
            added += 1
        except SlotOverlapError:
            pass
    return added


def _replenish_demo_slots(
    store,
    photographer: Dict[str, Any],
    today: date,
    target_count: int = 16,
) -> int:
    """Ensure a demo photographer has at least target_count genuinely bookable slots (8..60 days ahead)."""
    pid = photographer["photographer_id"]
    if pid == "ph-tara-iyer" or photographer.get("owner_email"):
        return 0
    current_ist = now_ist()
    existing_slots = store.list_slots(pid, date_from=today.strftime("%Y-%m-%d"))
    eligible_count = sum(1 for s in existing_slots if is_slot_bookable(s, current_ist))
    if eligible_count >= target_count:
        return 0

    duration = int(photographer.get("session_duration_minutes") or 90)
    duration = max(30, min(duration, 240))
    windows = [
        ("09:00", "Morning session"),
        ("14:00", "Afternoon session"),
        ("17:30", "Golden-hour / evening session"),
    ]
    added = 0
    needed = target_count - eligible_count
    for day_offset in range(8, 60):
        if added >= needed:
            break
        target_date = (today + timedelta(days=day_offset)).strftime("%Y-%m-%d")
        start_t, note = windows[(day_offset + len(pid)) % len(windows)]
        sh, sm = map(int, start_t.split(":"))
        end_total = sh * 60 + sm + duration
        if end_total >= 23 * 60:
            continue
        end_t = f"{end_total // 60:02d}:{end_total % 60:02d}"
        try:
            store.add_slot(
                photographer_id=pid,
                slot_date=target_date,
                start_time=start_t,
                end_time=end_t,
                status="available",
                notes=f"{note} ({photographer.get('city', 'Studio')})",
            )
            added += 1
        except SlotOverlapError:
            pass
    return added


def _ensure_10_samples(rec: Dict[str, Any]) -> bool:
    pid = rec["photographer_id"]
    imgs = list(rec.get("portfolio_images") or [])
    existing_urls = {img.get("url") for img in imgs if isinstance(img, dict)}
    added_any = False
    themes = [
        "Preparations & Morning Light",
        "Candid Portraits",
        "Ceremony & Vows",
        "Architectural Framing",
        "Backstage & Quiet Focus",
        "Golden Hour Movement",
        "Detail & Texture",
        "Evening Reception",
        "Wide Environmental Scene",
        "Closing Frame",
    ]
    for i in range(1, 11):
        url = f"/media/images/samples/{pid}/sample-{i:02d}.svg"
        if url not in existing_urls:
            imgs.append(
                {
                    "url": url,
                    "caption": f"{themes[i - 1]} — {rec.get('name', pid)}",
                    "credit": f"Illustrative Demo Work · {rec.get('name', pid)}",
                }
            )
            existing_urls.add(url)
            added_any = True
    if added_any:
        rec["portfolio_images"] = imgs
    return added_any


def _replenish_demo_slots(
    store,
    photographer: Dict[str, Any],
    today: date,
    target_count: int = 16,
) -> int:
    """Ensure a demo photographer has at least target_count genuinely bookable slots (8..60 days ahead)."""
    pid = photographer["photographer_id"]
    if pid == "ph-tara-iyer" or photographer.get("owner_email"):
        return 0
    current_ist = now_ist()
    existing_slots = store.list_slots(pid, date_from=today.strftime("%Y-%m-%d"))
    eligible_count = sum(1 for s in existing_slots if is_slot_bookable(s, current_ist))
    if eligible_count >= target_count:
        return 0

    duration = int(photographer.get("session_duration_minutes") or 90)
    duration = max(30, min(duration, 240))
    windows = [
        ("09:00", "Morning session"),
        ("14:00", "Afternoon session"),
        ("17:30", "Golden-hour / evening session"),
    ]
    added = 0
    needed = target_count - eligible_count
    for day_offset in range(8, 60):
        if added >= needed:
            break
        target_date = (today + timedelta(days=day_offset)).strftime("%Y-%m-%d")
        start_t, note = windows[(day_offset + len(pid)) % len(windows)]
        sh, sm = map(int, start_t.split(":"))
        end_total = sh * 60 + sm + duration
        if end_total >= 23 * 60:
            continue
        end_t = f"{end_total // 60:02d}:{end_total % 60:02d}"
        try:
            store.add_slot(
                photographer_id=pid,
                slot_date=target_date,
                start_time=start_t,
                end_time=end_t,
                status="available",
                notes=f"{note} ({photographer.get('city', 'Studio')})",
            )
            added += 1
        except SlotOverlapError:
            pass
    return added


def seed_demo_data(store, is_local: bool = True, force: bool = False) -> Dict[str, int]:
    """Seed or gently migrate 12+ demo photographers while preserving existing bookings & admin edits."""
    existing = store.list_photographers(active_only=False)
    today = date.today()
    schedule_templates = {
        "ph-ananya-rao": [
            (1, "09:30", "11:30", "Morning heritage courtyard walk"),
            (2, "16:30", "18:30", "Golden hour couple editorial"),
            (4, "10:00", "12:00", "Intimate portrait session"),
            (6, "16:00", "18:00", "Sunset architectural location"),
        ],
        "ph-marcus-vance": [
            (1, "11:00", "12:30", "Bandra natural-light studio"),
            (2, "14:00", "15:30", "Creative headshot session"),
            (3, "16:30", "18:00", "Dramatic key-light portrait"),
            (5, "10:30", "12:00", "Editorial portrait session"),
        ],
        "ph-dev-kapoor": [
            (2, "17:30", "19:00", "Twilight outdoor celebration"),
            (3, "19:30", "21:00", "Evening gathering & dinner"),
            (5, "18:00", "19:30", "Cultural showcase coverage"),
            (8, "17:00", "18:30", "Live performance documentary"),
        ],
        "ph-samarth-mehta": [
            (1, "08:30", "10:00", "Morning documentary walk"),
            (3, "16:30", "18:00", "Golden-hour family story"),
            (5, "09:30", "11:00", "Neighborhood lifestyle essay"),
            (7, "17:00", "18:30", "Sunset documentary portrait"),
        ],
        "ph-nisha-kulkarni": [
            (2, "09:00", "10:00", "Morning convocation steps walk"),
            (4, "16:30", "17:30", "Golden-hour campus portraits"),
            (6, "17:00", "18:00", "Family & graduate celebration"),
        ],
        "ph-arjun-menon": [
            (2, "10:00", "12:00", "Fort Kochi conservatory session"),
            (5, "16:30", "18:30", "Coastal sunset couple walk"),
        ],
        "ph-riya-chatterjee": [
            (1, "13:00", "15:00", "Studio fashion lookbook"),
            (4, "15:00", "17:00", "Editorial portrait session"),
        ],
        "ph-vikram-singhania": [
            (3, "10:00", "12:30", "Commercial brand session"),
            (6, "14:00", "16:30", "Hospitality architecture shoot"),
        ],
        "ph-kavita-deshmukh": [
            (1, "08:00", "09:15", "Morning park family session"),
            (4, "16:45", "18:00", "Golden-hour family gathering"),
        ],
        "ph-rohit-bhatia": [
            (2, "18:00", "19:30", "Evening stage coverage"),
            (7, "11:00", "12:30", "Corporate summit keynote"),
        ],
        "ph-meera-subramanian": [
            (3, "07:30", "09:30", "Morning heritage portrait"),
            (5, "16:00", "18:00", "Cultural rehearsal essay"),
        ],
        # ph-tara-iyer intentionally starts with 0 open slots to demonstrate "No sessions currently available"
        "ph-tara-iyer": [],
    }

    if existing and not force:
        by_id = {p["photographer_id"]: p for p in existing}
        photographers_added = 0
        slots_added = 0

        for cur in existing:
            changed = False
            updated = dict(cur)
            migrated_cover = _migrate_media_url(cur.get("cover_image", ""))
            if migrated_cover != cur.get("cover_image", ""):
                updated["cover_image"] = migrated_cover
                changed = True
            migrated_portfolio = []
            for item in cur.get("portfolio_images", []):
                new_item = dict(item)
                new_url = _migrate_media_url(new_item.get("url", ""))
                if new_url != new_item.get("url", ""):
                    new_item["url"] = new_url
                    changed = True
                migrated_portfolio.append(new_item)
            if changed:
                updated["portfolio_images"] = migrated_portfolio
                store.upsert_photographer(updated)
                by_id[cur["photographer_id"]] = updated

        legacy_elena = by_id.get("ph-elena-rostova")
        if legacy_elena and legacy_elena.get("is_active", True):
            elena_bookings = store.list_bookings_admin(photographer_id="ph-elena-rostova")
            if elena_bookings:
                archived = dict(legacy_elena)
                archived["is_active"] = False
                store.upsert_photographer(archived)

        for demo in get_demo_photographers():
            cur = by_id.get(demo["photographer_id"])
            if cur is None:
                record = dict(demo)
                _ensure_10_samples(record)
                record["sns_subscription_status"] = (
                    "local_confirmed" if is_local else "not_subscribed"
                )
                record["sns_subscription_arn"] = (
                    f"local:confirmed:{record['email']}" if is_local else ""
                )
                store.upsert_photographer(record)
                photographers_added += 1
                slots_added += _seed_slots_for(
                    store,
                    record["photographer_id"],
                    schedule_templates.get(record["photographer_id"], []),
                    today,
                )
                slots_added += _replenish_demo_slots(store, record, today)
            else:
                updated = dict(cur)
                changed = _ensure_10_samples(updated)
                for field in (
                    "camera_model",
                    "lenses",
                    "gear_note",
                    "public_email",
                    "public_phone",
                    "shoots",
                    "career_highlight_shoot_id",
                    "career_highlight_reason",
                    "equipment",
                ):
                    if not updated.get(field) and demo.get(field):
                        updated[field] = demo[field]
                        changed = True
                if not updated.get("experience_years") and demo.get("experience_years"):
                    updated["experience_years"] = demo["experience_years"]
                    changed = True
                if updated.get("email", "").endswith("@capturemoments.studio"):
                    updated["email"] = demo["email"]
                    changed = True
                if changed:
                    store.upsert_photographer(updated)
                slots_added += _replenish_demo_slots(store, updated, today)

        return {"photographers_added": photographers_added, "slots_added": slots_added}

    photographers_added = 0
    slots_added = 0
    for p_data in get_demo_photographers():
        record = dict(p_data)
        _ensure_10_samples(record)
        record["sns_subscription_status"] = "local_confirmed" if is_local else "not_subscribed"
        record["sns_subscription_arn"] = (
            f"local:confirmed:{record['email']}" if is_local else ""
        )
        store.upsert_photographer(record)
        photographers_added += 1
        slots_added += _seed_slots_for(
            store,
            record["photographer_id"],
            schedule_templates.get(record["photographer_id"], []),
            today,
        )

    return {"photographers_added": photographers_added, "slots_added": slots_added}


# =============================================================================
# 7. FLASK APPLICATION FACTORY, ROUTES & CLI
# =============================================================================


def _build_store(app_config: Dict[str, Any]):
    if app_config["STORAGE_BACKEND"] == "dynamodb":
        return DynamoStore(
            aws_region=app_config["AWS_REGION"],
            table_prefix=app_config["DYNAMODB_TABLE_PREFIX"],
            endpoint_url=app_config.get("DYNAMODB_ENDPOINT_URL"),
        )
    return LocalStore(db_path=app_config["LOCAL_DB_PATH"])


def create_app(config_overrides: Optional[Dict[str, Any]] = None) -> Flask:
    app = Flask(__name__, static_folder=None, template_folder="templates")
    app.config.from_object(Config)
    app.config["SECRET_KEY"] = Config.get_secret_key()
    app.config["CSRF_ENABLED"] = True
    app.config["AUTO_SEED"] = True

    if config_overrides:
        app.config.update(config_overrides)

    logs_dir = Path(app.config["LOGS_DIR"])
    media_dir = Path(app.config["MEDIA_DIR"])
    upload_dir = Path(app.config["UPLOAD_DIR"])
    media_dir.mkdir(parents=True, exist_ok=True)
    upload_dir.mkdir(parents=True, exist_ok=True)

    reporter = app.config.get("REPORTER") or CloudWatchReporter(
        logs_dir=logs_dir,
        enabled=bool(app.config.get("CLOUDWATCH_ENABLED", False)),
        aws_region=app.config["AWS_REGION"],
        log_group=app.config["CLOUDWATCH_LOG_GROUP"],
        log_stream=app.config["CLOUDWATCH_LOG_STREAM"],
        namespace=app.config["CLOUDWATCH_NAMESPACE"],
    )

    store = app.config.get("STORE") or _build_store(app.config)
    notifier = app.config.get("NOTIFIER") or NotificationService(
        backend=app.config["NOTIFICATION_BACKEND"],
        store=store,
        reporter=reporter,
        aws_region=app.config["AWS_REGION"],
        sns_topic_arn=app.config["SNS_TOPIC_ARN"],
        studio_timezone=app.config["STUDIO_TIMEZONE"],
    )

    login_limiter = LoginRateLimiter(max_attempts=5, window_seconds=600)
    app.extensions["store"] = store
    app.extensions["notifier"] = notifier
    app.extensions["reporter"] = reporter
    app.extensions["login_limiter"] = login_limiter

    if app.config.get("AUTO_SEED", True) and app.config["STORAGE_BACKEND"] == "local":
        seed_demo_data(store, is_local=notifier.is_local(), force=False)

    # --- Template Filters & Context ---

    @app.template_filter("human_date")
    def human_date_filter(value: str) -> str:
        try:
            d = datetime.strptime(value, "%Y-%m-%d").date()
            return d.strftime("%a, %b %d, %Y")
        except Exception:
            return value

    @app.template_filter("human_time")
    def human_time_filter(value: str) -> str:
        try:
            t = datetime.strptime(value, "%H:%M")
            return t.strftime("%I:%M %p").lstrip("0")
        except Exception:
            return value

    @app.template_filter("parse_json")
    def parse_json_filter(value: Any) -> Dict[str, Any]:
        if isinstance(value, dict):
            return value
        if not value:
            return {}
        try:
            return json.loads(value)
        except Exception:
            return {}

    @app.context_processor
    def inject_globals():
        return {
            "csrf_token": get_csrf_token,
            "current_user": g.get("current_user"),
            "is_local_mode": notifier.is_local(),
            "storage_backend": store.backend_name,
            "app_mode": app.config["APP_MODE"],
            "studio_timezone": app.config["STUDIO_TIMEZONE"],
        }

    # --- Request Hooks ---

    @app.before_request
    def load_user_and_protect_csrf():
        user_email = session.get("user_email")
        if user_email:
            user = store.get_user_by_email(user_email)
            if user is None:
                session.pop("user_email", None)
            g.current_user = user
        else:
            g.current_user = None

        if app.config.get("CSRF_ENABLED", True):
            validate_csrf()

    # --- Media & Health Routes ---

    @app.route("/media/<path:filename>")
    def serve_media(filename: str):
        """Serve images and uploads safely from media/ without using static/."""
        if not filename or filename.startswith("/") or ".." in Path(filename).parts:
            abort(404)
        base_root = media_dir.resolve()
        candidate = (base_root / filename).resolve()
        try:
            candidate.relative_to(base_root)
        except ValueError:
            abort(404)
        if not candidate.is_file():
            abort(404)
        return send_from_directory(base_root, filename)

    @app.route("/health")
    def health():
        return jsonify(
            {
                "status": "ok",
                "mode": app.config["APP_MODE"],
                "storage": store.backend_name,
                "notifications": "local_simulated" if notifier.is_local() else "aws_sns",
                "timezone": app.config["STUDIO_TIMEZONE"],
            }
        )

    # --- Public & Client Routes ---

    @app.route("/")
    def index():
        """Minimal brand entrance: aperture-C logo, CaptureMoments, and Explore button."""
        return render_template("index.html")

    @app.route("/photographers")
    def photographers():
        """Preserve legacy /photographers URL by redirecting to /explore."""
        return redirect(url_for("explore", **request.args.to_dict(flat=True)))

    @app.route("/explore")
    def explore():
        specialty_filter = (request.args.get("specialty") or "").strip()
        availability_filter = (request.args.get("availability") or "all").strip().lower()
        date_filter = (request.args.get("date") or "").strip()
        query = (request.args.get("q") or "").strip().lower()
        today_str = now_ist().strftime("%Y-%m-%d")
        current_ist = now_ist()

        if date_filter:
            try:
                parse_date_str(date_filter)
            except ValueError:
                flash("Please choose a valid date in YYYY-MM-DD format.", "error")
                date_filter = ""

        all_photographers = store.list_photographers(active_only=True)
        all_specialties = sorted(
            {sp for p in all_photographers for sp in p.get("specialties", [])}
        )

        filtered = []
        for p in all_photographers:
            if specialty_filter and specialty_filter not in p.get("specialties", []):
                continue
            if query:
                haystack = " ".join(
                    [
                        p["name"],
                        p["city"],
                        p["tagline"],
                        p.get("camera_model", ""),
                        " ".join(p.get("specialties", [])),
                    ]
                ).lower()
                if query not in haystack:
                    continue

            raw_slots = store.list_slots(
                p["photographer_id"],
                status="available",
                date_from=today_str,
                slot_date=date_filter or None,
            )
            open_slots = [s for s in raw_slots if is_slot_bookable(s, current_ist)]
            if date_filter and not open_slots:
                continue
            if availability_filter == "available_now" and not open_slots:
                continue

            filtered.append(
                {
                    **p,
                    "open_count": len(open_slots),
                    "next_slot": open_slots[0] if open_slots else None,
                    "rating_summary": store.get_photographer_rating_summary(p["photographer_id"]),
                }
            )

        featured_story = None
        for p in all_photographers:
            shoots = [s for s in (p.get("shoots") or []) if s.get("published", True)]
            if not shoots:
                continue
            hl_id = p.get("career_highlight_shoot_id", "")
            chosen = next((s for s in shoots if s.get("shoot_id") == hl_id), shoots[0])
            samples = chosen.get("samples") or []
            lead_img = samples[0]["url"] if samples else p.get("cover_image") or f"/media/images/samples/{p['photographer_id']}/sample-01.svg"
            featured_story = {
                "photographer_id": p["photographer_id"],
                "photographer_name": p["name"],
                "city": chosen.get("location") or p.get("city", ""),
                "shoot_id": chosen.get("shoot_id", ""),
                "title": chosen.get("title", "Featured Documentary Story"),
                "story": chosen.get("story", ""),
                "image_url": lead_img,
            }
            break

        return render_template(
            "explore.html",
            photographers=filtered,
            featured_story=featured_story,
            total_count=len(all_photographers),
            all_specialties=all_specialties,
            specialty_filter=specialty_filter,
            availability_filter=availability_filter,
            date_filter=date_filter,
            query=request.args.get("q", ""),
        )

    @app.route("/photographers/<photographer_id>")
    def photographer_profile(photographer_id: str):
        photographer = store.get_photographer(photographer_id)
        is_owner = (
            g.current_user is not None
            and g.current_user.get("role") == "photographer"
            and g.current_user.get("photographer_id") == photographer_id
        )
        is_admin = g.current_user is not None and g.current_user.get("role") == "admin"
        if not photographer or (
            not photographer.get("is_active", True) and not (is_owner or is_admin)
        ):
            abort(404, description="Photographer profile not found.")

        selected_date = (request.args.get("date") or "").strip()
        if selected_date:
            try:
                parse_date_str(selected_date)
            except ValueError:
                selected_date = ""

        today_str = now_ist().strftime("%Y-%m-%d")
        current_ist = now_ist()
        all_slots_upcoming = store.list_slots(photographer_id, date_from=today_str)
        all_open_slots = [s for s in all_slots_upcoming if is_slot_bookable(s, current_ist)]

        date_counts: Dict[str, int] = {}
        cutoff_dates: set = set()
        booked_dates: set = set()
        for slot in all_slots_upcoming:
            d = slot["slot_date"]
            if is_slot_bookable(slot, current_ist):
                date_counts[d] = date_counts.get(d, 0) + 1
            elif slot.get("status") == "available":
                cutoff_dates.add(d)
            elif slot.get("status") == "booked":
                booked_dates.add(d)

        available_dates = [
            {"date": d, "count": count} for d, count in sorted(date_counts.items())
        ]
        earliest_slot = all_open_slots[0] if all_open_slots else None
        visible_slots = (
            [s for s in all_open_slots if s["slot_date"] == selected_date]
            if selected_date
            else all_open_slots
        )

        # Published shoots sorted by shoot_date descending
        published_shoots = [
            s for s in photographer.get("shoots", []) if s.get("published", True)
        ]
        published_shoots.sort(key=lambda s: s.get("shoot_date", ""), reverse=True)
        latest_shoot = published_shoots[0] if published_shoots else None

        highlight_id = photographer.get("career_highlight_shoot_id", "")
        career_highlight = next(
            (s for s in published_shoots if s.get("shoot_id") == highlight_id),
            None,
        )
        same_latest_and_highlight = bool(
            latest_shoot
            and career_highlight
            and latest_shoot.get("shoot_id") == career_highlight.get("shoot_id")
        )

        equipment = photographer.get("equipment") or []
        if not equipment and (photographer.get("camera_model") or photographer.get("lenses")):
            equipment = []
            if photographer.get("camera_model"):
                equipment.append(
                    {
                        "id": "cam-1",
                        "kind": "camera",
                        "model": photographer["camera_model"],
                        "specs": "Primary camera body",
                        "usage": photographer.get("gear_note") or "Main session camera.",
                        "viewer_type": "still" if not photographer.get("cover_image") else "3d_model",
                        "model_preset": "mirrorless",
                        "image_url": photographer.get("cover_image", ""),
                    }
                )
            for idx, lens_name in enumerate(photographer.get("lenses", []), start=1):
                equipment.append(
                    {
                        "id": f"lens-{idx}",
                        "kind": "lens",
                        "model": lens_name,
                        "specs": "Studio lens",
                        "usage": photographer.get("gear_note") or "Session lens.",
                        "viewer_type": "still",
                        "model_preset": "",
                        "image_url": photographer.get("cover_image", ""),
                    }
                )

        return render_template(
            "photographer_profile.html",
            photographer=photographer,
            slots=visible_slots,
            all_open_count=len(all_open_slots),
            available_dates=available_dates,
            cutoff_dates=sorted(cutoff_dates),
            booked_dates=sorted(booked_dates),
            earliest_slot=earliest_slot,
            selected_date=selected_date,
            today_str=today_str,
            latest_shoot=latest_shoot,
            career_highlight=career_highlight,
            same_latest_and_highlight=same_latest_and_highlight,
            equipment=equipment,
            reviews=store.list_reviews_for_photographer(photographer_id),
            rating_summary=store.get_photographer_rating_summary(photographer_id),
            is_owner=is_owner,
        )

    @app.route("/accounts")
    def accounts():
        """Account hub with 4 clearly labeled entry points for Customers and Photographers."""
        return render_template("accounts.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.current_user:
            return redirect(url_for("my_bookings"))

        next_url = safe_next_url(request.values.get("next", ""), fallback=url_for("my_bookings"))

        if request.method == "POST":
            full_name = (request.form.get("full_name") or "").strip()
            email = normalize_email(request.form.get("email", ""))
            phone = (request.form.get("phone") or "").strip()
            city = (request.form.get("city") or "").strip()
            preferred_contact = (request.form.get("preferred_contact") or "email").strip().lower()
            if preferred_contact not in ("email", "phone"):
                preferred_contact = "email"

            nav_action = (request.form.get("nav_action") or "").strip()
            if nav_action == "back":
                return render_template(
                    "register.html",
                    step=1,
                    full_name=full_name,
                    email=email,
                    phone=phone,
                    city=city,
                    preferred_contact=preferred_contact,
                    next_url=next_url,
                )

            if nav_action == "next":
                step1_errors = []
                if len(full_name) < 2:
                    step1_errors.append("Please enter your full name.")
                if not is_valid_email(email):
                    step1_errors.append("Please enter a valid email address.")
                if preferred_contact == "phone" and not phone:
                    step1_errors.append(
                        "Please enter a phone number if phone is your preferred contact method."
                    )
                if step1_errors:
                    for err in step1_errors:
                        flash(err, "error")
                    return (
                        render_template(
                            "register.html",
                            step=1,
                            full_name=full_name,
                            email=email,
                            phone=phone,
                            city=city,
                            preferred_contact=preferred_contact,
                            next_url=next_url,
                        ),
                        400,
                    )
                return render_template(
                    "register.html",
                    step=2,
                    full_name=full_name,
                    email=email,
                    phone=phone,
                    city=city,
                    preferred_contact=preferred_contact,
                    next_url=next_url,
                )

            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""

            errors = []
            if len(full_name) < 2:
                errors.append("Please enter your full name.")
            if not is_valid_email(email):
                errors.append("Please enter a valid email address.")
            if preferred_contact == "phone" and not phone:
                errors.append(
                    "Please enter a phone number if phone is your preferred contact method."
                )
            if len(password) < 8:
                errors.append("Password must be at least 8 characters long.")
            if password != confirm_password:
                errors.append("Passwords do not match.")

            if errors:
                for err in errors:
                    flash(err, "error")
                target_step = 1 if (len(full_name) < 2 or not is_valid_email(email)) else 2
                return (
                    render_template(
                        "register.html",
                        step=target_step,
                        full_name=full_name,
                        email=email,
                        phone=phone,
                        city=city,
                        preferred_contact=preferred_contact,
                        next_url=next_url,
                    ),
                    400,
                )

            try:
                user = store.create_user(
                    email=email,
                    full_name=full_name,
                    password_hash=hash_password(password),
                    role="client",
                    phone=phone,
                    city=city,
                    preferred_contact=preferred_contact,
                )
            except DuplicateEmailError:
                flash(
                    "An account with this email already exists. Please sign in instead.",
                    "error",
                )
                return (
                    render_template(
                        "register.html",
                        step=1,
                        full_name=full_name,
                        email=email,
                        phone=phone,
                        city=city,
                        preferred_contact=preferred_contact,
                        next_url=next_url,
                    ),
                    409,
                )

            session.clear()
            session["user_email"] = user["email"]
            get_csrf_token()

            sub_result = notifier.subscribe_email(user["email"], recipient_role="client")
            reporter.log_event(
                "info",
                "client_registered",
                f"Registered client {mask_email(user['email'])}",
                {"user_id": user["user_id"]},
            )
            flash(
                f"Welcome to CaptureMoments, {user['full_name']}! {sub_result['message']}",
                "success",
            )
            return redirect(next_url)

        return render_template("register.html", step=1, preferred_contact="email", next_url=next_url)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.current_user:
            if g.current_user.get("role") == "admin":
                return redirect(url_for("admin_dashboard"))
            return redirect(url_for("my_bookings"))

        next_url = safe_next_url(request.values.get("next", ""), fallback="")

        if request.method == "POST":
            email = normalize_email(request.form.get("email", ""))
            password = request.form.get("password") or ""
            client_ip = (request.remote_addr or "local").strip()
            rate_key = f"{client_ip}:{email}"

            retry_after = login_limiter.is_blocked(rate_key)
            if retry_after > 0:
                minutes = max(1, (retry_after + 59) // 60)
                flash(
                    f"Too many sign-in attempts. Please wait about {minutes} minute(s) before trying again.",
                    "error",
                )
                return render_template("login.html", email=email, next_url=next_url), 429

            user = store.get_user_by_email(email)
            if not user or not verify_password(user.get("password_hash", ""), password):
                login_limiter.record_failure(rate_key)
                reporter.log_event(
                    "warning",
                    "login_failed",
                    f"Failed sign-in attempt for {mask_email(email)}",
                    {},
                )
                flash("Incorrect email or password. Please try again.", "error")
                return render_template("login.html", email=email, next_url=next_url), 401

            login_limiter.clear(rate_key)
            session.clear()
            session["user_email"] = user["email"]
            get_csrf_token()
            flash(f"Signed in as {user['full_name']}.", "success")

            if next_url:
                return redirect(next_url)
            if user.get("role") == "admin":
                return redirect(url_for("admin_dashboard"))
            if user.get("role") == "photographer":
                return redirect(url_for("studio_dashboard"))
            return redirect(url_for("my_bookings"))

        return render_template("login.html", next_url=next_url)

    @app.route("/photographer/register", methods=["GET", "POST"])
    def register_photographer():
        if g.current_user:
            if g.current_user.get("role") == "photographer":
                return redirect(url_for("studio_dashboard"))
            return redirect(url_for("my_bookings"))

        if request.method == "POST":
            full_name = (request.form.get("full_name") or "").strip()
            email = normalize_email(request.form.get("email", ""))
            city = (request.form.get("city") or "").strip()
            specialties_raw = (request.form.get("specialties") or "").strip()
            specialties = [s.strip() for s in specialties_raw.split(",") if s.strip()]
            public_email = normalize_email(request.form.get("public_email", ""))
            public_phone = (request.form.get("public_phone") or "").strip()
            preferred_contact = (request.form.get("preferred_contact") or "email").strip().lower()
            if preferred_contact not in ("email", "phone"):
                preferred_contact = "email"
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""

            errors = []
            if len(full_name) < 2:
                errors.append("Please enter your professional name.")
            if not is_valid_email(email):
                errors.append("Please enter a valid account email address.")
            if not city:
                errors.append("Please enter your city.")
            if not specialties:
                errors.append("Please list at least one photography specialty.")
            if preferred_contact == "phone" and not public_phone:
                errors.append("Please provide a business phone if phone is your preferred contact.")
            if len(password) < 8:
                errors.append("Password must be at least 8 characters long.")
            if password != confirm_password:
                errors.append("Passwords do not match.")

            if errors:
                for err in errors:
                    flash(err, "error")
                return (
                    render_template(
                        "photographer_register.html",
                        full_name=full_name,
                        email=email,
                        city=city,
                        specialties=specialties_raw,
                        public_email=public_email,
                        public_phone=public_phone,
                        preferred_contact=preferred_contact,
                    ),
                    400,
                )

            if store.get_user_by_email(email):
                flash("An account with this email already exists. Please sign in.", "error")
                return (
                    render_template(
                        "photographer_register.html",
                        full_name=full_name,
                        email=email,
                        city=city,
                        specialties=specialties_raw,
                        public_email=public_email,
                        public_phone=public_phone,
                        preferred_contact=preferred_contact,
                    ),
                    409,
                )

            # Create photographer profile (unpublished draft until they publish)
            photographer_record = store.upsert_photographer(
                {
                    "name": full_name,
                    "email": email,
                    "public_email": public_email,
                    "public_phone": public_phone,
                    "owner_email": email,
                    "city": city,
                    "tagline": f"Photography sessions in {city}",
                    "bio": f"{full_name} is an independent photographer based in {city}.",
                    "experience_years": 3,
                    "specialties": specialties,
                    "session_rate": "₹7,500 / session",
                    "session_duration_minutes": 90,
                    "cover_image": "",
                    "portfolio_images": [],
                    "shoots": [],
                    "camera_model": "",
                    "lenses": [],
                    "gear_note": "",
                    "equipment": [],
                    "is_active": False,
                }
            )

            user = store.create_user(
                email=email,
                full_name=full_name,
                password_hash=hash_password(password),
                role="photographer",
                phone=public_phone,
                city=city,
                preferred_contact=preferred_contact,
                photographer_id=photographer_record["photographer_id"],
            )

            session.clear()
            session["user_email"] = user["email"]
            get_csrf_token()

            notifier.subscribe_email(user["email"], recipient_role="photographer")
            reporter.log_event(
                "info",
                "photographer_registered",
                f"Registered photographer {mask_email(user['email'])}",
                {"photographer_id": photographer_record["photographer_id"]},
            )
            flash(
                f"Welcome to CaptureMoments Studio, {full_name}! Complete your profile, add a shoot, and publish when ready.",
                "success",
            )
            return redirect(url_for("studio_dashboard"))

        return render_template("photographer_register.html", preferred_contact="email")

    @app.route("/photographer/login", methods=["GET", "POST"])
    def login_photographer():
        if g.current_user:
            if g.current_user.get("role") == "photographer":
                return redirect(url_for("studio_dashboard"))
            if g.current_user.get("role") == "admin":
                return redirect(url_for("admin_dashboard"))
            return redirect(url_for("my_bookings"))

        next_url = safe_next_url(request.values.get("next", ""), fallback="")

        if request.method == "POST":
            email = normalize_email(request.form.get("email", ""))
            password = request.form.get("password") or ""
            client_ip = (request.remote_addr or "local").strip()
            rate_key = f"{client_ip}:{email}"

            retry_after = login_limiter.is_blocked(rate_key)
            if retry_after > 0:
                minutes = max(1, (retry_after + 59) // 60)
                flash(
                    f"Too many sign-in attempts. Please wait about {minutes} minute(s) before trying again.",
                    "error",
                )
                return render_template("photographer_login.html", email=email, next_url=next_url), 429

            user = store.get_user_by_email(email)
            if not user or not verify_password(user.get("password_hash", ""), password):
                login_limiter.record_failure(rate_key)
                flash("Incorrect email or password. Please try again.", "error")
                return render_template("photographer_login.html", email=email, next_url=next_url), 401

            if user.get("role") != "photographer":
                flash("This account is registered as a customer. Please use Customer Sign In.", "error")
                return redirect(url_for("login"))

            login_limiter.clear(rate_key)
            session.clear()
            session["user_email"] = user["email"]
            get_csrf_token()
            flash(f"Signed in to Studio as {user['full_name']}.", "success")
            return redirect(next_url or url_for("studio_dashboard"))

        return render_template("photographer_login.html", next_url=next_url)

    @app.route("/account/profile", methods=["GET", "POST"])
    @login_required
    def customer_profile():
        if g.current_user.get("role") == "photographer":
            return redirect(url_for("studio_profile"))

        if request.method == "POST":
            full_name = (request.form.get("full_name") or "").strip()
            phone = (request.form.get("phone") or "").strip()
            city = (request.form.get("city") or "").strip()
            preferred_contact = (request.form.get("preferred_contact") or "email").strip().lower()

            if len(full_name) < 2:
                flash("Please enter your full name.", "error")
                return render_template("customer_profile.html"), 400
            if preferred_contact == "phone" and not phone:
                flash("Please enter a phone number if phone is your preferred contact.", "error")
                return render_template("customer_profile.html"), 400

            updated = store.update_user_profile(
                email=g.current_user["email"],
                full_name=full_name,
                phone=phone,
                city=city,
                preferred_contact=preferred_contact,
            )
            if updated:
                g.current_user = updated
            flash("Your profile details have been updated.", "success")
            return redirect(url_for("customer_profile"))

        return render_template("customer_profile.html")

    # --- Photographer Studio Routes (Strictly Scoped to Owner) ---

    @app.route("/studio")
    @photographer_required
    def studio_dashboard():
        pid = g.current_user["photographer_id"]
        photographer = store.get_photographer(pid)
        if not photographer:
            abort(404)
        today_str = now_ist().strftime("%Y-%m-%d")
        current_ist = now_ist()
        open_slots = store.list_slots(pid, status="available", date_from=today_str)
        bookings = store.list_bookings_admin(photographer_id=pid)
        return render_template(
            "studio_dashboard.html",
            photographer=photographer,
            open_slot_count=len(open_slots),
            bookings=bookings[:5],
            bookings_count=len(bookings),
        )

    @app.route("/studio/profile", methods=["GET", "POST"])
    @photographer_required
    def studio_profile():
        pid = g.current_user["photographer_id"]
        photographer = store.get_photographer(pid)
        if not photographer:
            abort(404)

        if request.method == "POST":
            name = (request.form.get("name") or "").strip()
            city = (request.form.get("city") or "").strip()
            tagline = (request.form.get("tagline") or "").strip()
            bio = (request.form.get("bio") or "").strip()
            specialties = [
                s.strip()
                for s in (request.form.get("specialties") or "").split(",")
                if s.strip()
            ]
            session_rate = (request.form.get("session_rate") or "").strip()
            try:
                duration = int(request.form.get("session_duration_minutes") or 90)
            except ValueError:
                duration = 90
            try:
                exp_years = int(request.form.get("experience_years") or 3)
            except ValueError:
                exp_years = 3
            public_email = normalize_email(request.form.get("public_email", ""))
            public_phone = (request.form.get("public_phone") or "").strip()
            camera_model = (request.form.get("camera_model") or "").strip()
            lens_1 = (request.form.get("lens_1") or "").strip()
            lens_2 = (request.form.get("lens_2") or "").strip()
            lenses = [l for l in (lens_1, lens_2) if l]
            gear_note = (request.form.get("gear_note") or "").strip()
            is_active = request.form.get("is_active") == "on"

            cover_image = (request.form.get("cover_image") or "").strip()
            uploaded_file = request.files.get("cover_upload")
            if uploaded_file and uploaded_file.filename:
                if not is_allowed_image_filename(uploaded_file.filename):
                    flash("Uploaded portrait must be PNG, JPG, JPEG, or WEBP.", "error")
                    return render_template("studio_profile.html", photographer=photographer), 400
                safe_name = secure_filename(uploaded_file.filename)
                unique_name = f"{secrets.token_hex(4)}_{safe_name}"
                uploaded_file.save(upload_dir / unique_name)
                cover_image = f"/media/uploads/{unique_name}"

            if not name or not city or not specialties:
                flash("Name, city, and at least one specialty are required.", "error")
                return render_template("studio_profile.html", photographer=photographer), 400

            equipment = photographer.get("equipment", [])
            if camera_model or lenses:
                equipment = _build_default_equipment(
                    camera_model or "Studio Camera",
                    "mirrorless",
                    "Primary studio body",
                    gear_note or "Main session camera.",
                    lenses[0] if lenses else "Primary Studio Lens",
                    "Primary lens",
                    gear_note or "Primary session lens.",
                    lenses[1] if len(lenses) > 1 else "",
                    "Secondary lens",
                    gear_note or "Secondary session lens.",
                    cover_image or "/media/images/marcus-cover.jpg",
                )

            store.upsert_photographer(
                {
                    "photographer_id": pid,
                    "name": name,
                    "email": photographer["email"],
                    "public_email": public_email,
                    "public_phone": public_phone,
                    "owner_email": g.current_user["email"],
                    "city": city,
                    "tagline": tagline or f"Photography sessions in {city}",
                    "bio": bio or photographer["bio"],
                    "experience_years": max(0, min(exp_years, 60)),
                    "specialties": specialties,
                    "session_rate": session_rate or "₹7,500 / session",
                    "session_duration_minutes": max(30, min(duration, 480)),
                    "cover_image": cover_image,
                    "portfolio_images": photographer.get("portfolio_images", []),
                    "camera_model": camera_model,
                    "lenses": lenses,
                    "gear_note": gear_note,
                    "equipment": equipment,
                    "is_active": is_active,
                }
            )
            flash(
                "Studio profile saved and published!" if is_active else "Studio draft saved.",
                "success",
            )
            return redirect(url_for("studio_profile"))

        return render_template("studio_profile.html", photographer=photographer)

    @app.route("/studio/shoots", methods=["GET", "POST"])
    @photographer_required
    def studio_shoots():
        pid = g.current_user["photographer_id"]
        photographer = store.get_photographer(pid)
        if not photographer:
            abort(404)

        if request.method == "POST":
            title = (request.form.get("title") or "").strip()
            shoot_date = (request.form.get("shoot_date") or "").strip()
            location = (request.form.get("location") or "").strip()
            story = (request.form.get("story") or "").strip()
            sample_caption = (request.form.get("sample_caption") or "").strip()
            sample_credit = (request.form.get("sample_credit") or "").strip()
            make_highlight = request.form.get("make_highlight") == "on"
            highlight_reason = (request.form.get("highlight_reason") or "").strip()

            cover_url = (request.form.get("sample_url") or "").strip()
            uploaded_file = request.files.get("sample_upload")
            if uploaded_file and uploaded_file.filename:
                if not is_allowed_image_filename(uploaded_file.filename):
                    flash("Uploaded sample must be PNG, JPG, JPEG, or WEBP.", "error")
                    return render_template("studio_shoots.html", photographer=photographer), 400
                safe_name = secure_filename(uploaded_file.filename)
                unique_name = f"{secrets.token_hex(4)}_{safe_name}"
                uploaded_file.save(upload_dir / unique_name)
                cover_url = f"/media/uploads/{unique_name}"

            if not title or not shoot_date or not location or not cover_url:
                flash("Shoot title, date, location, and a sample image are required.", "error")
                return render_template("studio_shoots.html", photographer=photographer), 400

            shoot_id = f"shoot-{secrets.token_hex(4)}"
            new_shoot = {
                "shoot_id": shoot_id,
                "title": title,
                "shoot_date": shoot_date,
                "location": location,
                "story": story or f"Captured in {location}.",
                "cover_image": cover_url,
                "published": True,
                "samples": [
                    {
                        "url": cover_url,
                        "caption": sample_caption or title,
                        "credit": sample_credit,
                    }
                ],
            }
            shoots = list(photographer.get("shoots", []))
            shoots.append(new_shoot)
            portfolio_images = list(photographer.get("portfolio_images", []))
            portfolio_images.insert(
                0,
                {
                    "url": cover_url,
                    "caption": sample_caption or title,
                    "credit": sample_credit,
                },
            )

            update_payload = {
                **photographer,
                "shoots": shoots,
                "portfolio_images": portfolio_images,
            }
            if make_highlight or not photographer.get("career_highlight_shoot_id"):
                update_payload["career_highlight_shoot_id"] = shoot_id
                update_payload["career_highlight_reason"] = (
                    highlight_reason or "Selected by the photographer as a signature shoot."
                )

            store.upsert_photographer(update_payload)
            flash(f"Published shoot '{title}' to your portfolio.", "success")
            return redirect(url_for("studio_shoots"))

        return render_template("studio_shoots.html", photographer=photographer)

    @app.route("/studio/shoots/<shoot_id>/highlight", methods=["POST"])
    @photographer_required
    def studio_set_highlight(shoot_id: str):
        pid = g.current_user["photographer_id"]
        photographer = store.get_photographer(pid)
        if not photographer:
            abort(404)
        shoots = photographer.get("shoots", [])
        if not any(s.get("shoot_id") == shoot_id for s in shoots):
            abort(404)
        reason = (request.form.get("highlight_reason") or "").strip()
        store.upsert_photographer(
            {
                **photographer,
                "career_highlight_shoot_id": shoot_id,
                "career_highlight_reason": reason
                or photographer.get("career_highlight_reason")
                or "Selected by the photographer as a career highlight.",
            }
        )
        flash("Career Highlight shoot updated.", "success")
        return redirect(url_for("studio_shoots"))

    @app.route("/studio/schedule", methods=["GET", "POST"])
    @photographer_required
    def studio_schedule():
        pid = g.current_user["photographer_id"]
        photographer = store.get_photographer(pid)
        if not photographer:
            abort(404)

        if request.method == "POST":
            action = (request.form.get("action") or "add").strip()
            if action == "add":
                slot_date = (request.form.get("slot_date") or "").strip()
                start_time = (request.form.get("start_time") or "").strip()
                end_time = (request.form.get("end_time") or "").strip()
                status = (request.form.get("status") or "available").strip()
                notes = (request.form.get("notes") or "").strip()
                try:
                    slot = store.add_slot(pid, slot_date, start_time, end_time, status, notes)
                    flash(
                        f"Added {slot['status']} slot on {slot['slot_date']} ({slot['start_time']}–{slot['end_time']}).",
                        "success",
                    )
                except (ValidationError, SlotOverlapError) as exc:
                    flash(str(exc), "error")
            elif action in ("block", "unblock", "delete"):
                slot_id = (request.form.get("slot_id") or "").strip()
                try:
                    if action == "block":
                        store.set_slot_status(pid, slot_id, "blocked")
                        flash("Time slot blocked.", "info")
                    elif action == "unblock":
                        store.set_slot_status(pid, slot_id, "available")
                        flash("Time slot unblocked.", "success")
                    else:
                        store.delete_slot(pid, slot_id)
                        flash("Unbooked slot removed.", "info")
                except (SlotProtectedError, SlotNotFoundError, ValidationError) as exc:
                    flash(str(exc), "error")
            return redirect(url_for("studio_schedule"))

        slots = store.list_slots(pid)
        return render_template(
            "studio_schedule.html",
            photographer=photographer,
            slots=slots,
            today_str=date.today().strftime("%Y-%m-%d"),
        )

    @app.route("/studio/reservations")
    @photographer_required
    def studio_reservations():
        pid = g.current_user["photographer_id"]
        photographer = store.get_photographer(pid)
        if not photographer:
            abort(404)
        bookings = store.list_bookings_admin(photographer_id=pid)
        return render_template(
            "studio_reservations.html",
            photographer=photographer,
            bookings=bookings,
        )

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        get_csrf_token()
        flash("You have been signed out.", "info")
        return redirect(url_for("index"))

    @app.route("/book/<photographer_id>/<slot_id>", methods=["GET", "POST"])
    @login_required
    def book_session(photographer_id: str, slot_id: str):
        photographer = store.get_photographer(photographer_id)
        slot = store.get_slot(photographer_id, slot_id)
        if not photographer or not slot:
            abort(404, description="Requested photography session slot was not found.")

        today_str = now_ist().strftime("%Y-%m-%d")
        current_ist = now_ist()
        selected_equipment = (request.values.get("selected_equipment") or "").strip()

        if request.method == "GET":
            if slot.get("status") != "available" or not is_slot_bookable(slot, current_ist):
                remaining = [
                    s
                    for s in store.list_slots(photographer_id, status="available", date_from=today_str)
                    if is_slot_bookable(s, current_ist)
                ]
                reason = (
                    "This session is within the 7-day (168-hour) booking cutoff and cannot be reserved online."
                    if slot.get("status") == "available"
                    else "This time slot is no longer available for booking."
                )
                return (
                    render_template(
                        "booking_taken.html",
                        photographer=photographer,
                        attempted_slot=slot,
                        remaining_slots=remaining,
                        reason=reason,
                    ),
                    409,
                )

            submission_token = str(uuid.uuid4())
            return render_template(
                "book_review.html",
                photographer=photographer,
                slot=slot,
                submission_token=submission_token,
                selected_session_type=(photographer.get("specialties") or ["Photography Session"])[0],
                selected_equipment=selected_equipment,
                session_notes="",
            )

        if not is_slot_bookable(slot, current_ist):
            remaining = [
                s
                for s in store.list_slots(photographer_id, status="available", date_from=today_str)
                if is_slot_bookable(s, current_ist)
            ]
            return (
                render_template(
                    "booking_taken.html",
                    photographer=photographer,
                    attempted_slot=slot,
                    remaining_slots=remaining,
                    reason="This session is within the 7-day (168-hour) booking cutoff and cannot be confirmed.",
                ),
                409,
            )

        submission_token = (request.form.get("submission_token") or "").strip()
        session_type = (request.form.get("session_type") or "").strip()
        session_notes = (request.form.get("session_notes") or "").strip()
        if selected_equipment:
            session_notes = f"Kit: {selected_equipment}" + (f" | {session_notes}" if session_notes else "")
        client_phone = (request.form.get("client_phone") or g.current_user.get("phone") or "").strip()

        try:
            booking, already_existed = store.claim_slot_and_create_booking(
                photographer_id=photographer_id,
                slot_id=slot_id,
                client_email=g.current_user["email"],
                client_name=g.current_user["full_name"],
                client_phone=client_phone,
                session_type=session_type,
                session_notes=session_notes,
                submission_token=submission_token,
            )
        except SlotTakenError:
            reporter.log_event(
                "info",
                "double_booking_prevented",
                f"Prevented duplicate booking on {photographer_id}/{slot_id}",
                {"slot_id": slot_id},
            )
            reporter.record_metric("DoubleBookingPrevented", 1.0)
            remaining = store.list_slots(
                photographer_id, status="available", date_from=today_str
            )
            return (
                render_template(
                    "booking_taken.html",
                    photographer=photographer,
                    attempted_slot=slot,
                    remaining_slots=remaining,
                    reason=(
                        "This time slot was just taken by another client before your request "
                        "completed. No reservation was created."
                    ),
                ),
                409,
            )
        except SlotNotFoundError:
            abort(404, description="Requested slot was not found.")

        if not already_existed:
            reporter.log_event(
                "info",
                "booking_confirmed",
                f"Booking {booking['booking_ref']} created",
                {
                    "booking_id": booking["booking_id"],
                    "photographer_id": photographer_id,
                    "slot_id": slot_id,
                },
            )
            reporter.record_metric("BookingSucceeded", 1.0)
            notifier.send_booking_notifications(booking)

        return redirect(url_for("booking_confirmation", booking_id=booking["booking_id"]))

    @app.route("/bookings/<booking_id>/confirmation")
    @login_required
    def booking_confirmation(booking_id: str):
        booking = store.get_booking(booking_id)
        if not booking:
            abort(404, description="Booking not found.")
        if (
            booking["client_email"] != g.current_user["email"]
            and g.current_user.get("role") != "admin"
        ):
            abort(403, description="You do not have permission to view this booking.")
        photographer = store.get_photographer(booking["photographer_id"])
        return render_template(
            "booking_confirmation.html",
            booking=booking,
            photographer=photographer,
        )

    @app.route("/bookings/<booking_id>")
    @login_required
    def booking_detail(booking_id: str):
        booking = store.get_booking(booking_id)
        if not booking:
            abort(404, description="Booking not found.")
        if (
            booking["client_email"] != g.current_user["email"]
            and g.current_user.get("role") != "admin"
        ):
            abort(403, description="You do not have permission to view another client's booking.")
        photographer = store.get_photographer(booking["photographer_id"])
        return render_template(
            "booking_confirmation.html",
            booking=booking,
            photographer=photographer,
        )

    @app.route("/bookings/<booking_id>/retry-notification", methods=["POST"])
    @login_required
    def retry_booking_notification(booking_id: str):
        booking = store.get_booking(booking_id)
        if not booking:
            abort(404, description="Booking not found.")
        if (
            booking["client_email"] != g.current_user["email"]
            and g.current_user.get("role") != "admin"
        ):
            abort(403, description="You cannot retry notifications for another client's booking.")

        result = notifier.send_booking_notifications(booking)
        if result["status"] in ("sent", "simulated"):
            flash("Booking email notifications dispatched successfully.", "success")
        elif result["status"] == "partial":
            flash(
                "One email succeeded, but the other recipient still needs confirmation or failed. Check the delivery log below.",
                "info",
            )
        else:
            flash(
                "Email notification could not be sent yet. The booking remains safe—check the delivery log below for details.",
                "error",
            )
        next_target = safe_next_url(
            request.form.get("next", ""),
            fallback=url_for("booking_confirmation", booking_id=booking_id),
        )
        return redirect(next_target)

    @app.route("/my-bookings")
    @login_required
    def my_bookings():
        bookings = store.list_bookings_for_client(g.current_user["email"])
        for b in bookings:
            b["review"] = store.get_review_by_booking(b["booking_id"])
        return render_template("my_bookings.html", bookings=bookings)

    @app.route("/bookings/<booking_id>/review", methods=["POST"])
    @login_required
    def submit_booking_review(booking_id: str):
        booking = store.get_booking(booking_id)
        if not booking:
            abort(404, description="Booking not found.")
        if normalize_email(booking["client_email"]) != normalize_email(g.current_user["email"]):
            abort(403, description="You can only review your own bookings.")
        if booking.get("status") != "confirmed":
            flash("Only confirmed bookings can be reviewed.", "error")
            return redirect(url_for("my_bookings"))

        try:
            rating = int(request.form.get("rating", "0"))
        except ValueError:
            rating = 0
        comment = (request.form.get("comment") or "").strip()
        if rating < 1 or rating > 5:
            flash("Please choose a rating between 1 and 5 stars.", "error")
            return redirect(url_for("my_bookings"))
        if not comment:
            flash("Please write a short review before submitting.", "error")
            return redirect(url_for("my_bookings"))

        store.upsert_review(
            booking_id=booking_id,
            photographer_id=booking["photographer_id"],
            client_email=g.current_user["email"],
            client_name=g.current_user.get("full_name") or booking.get("client_name") or "Client",
            rating=rating,
            comment=comment,
        )
        flash("Your verified review has been saved.", "success")
        return redirect(url_for("my_bookings"))

    @app.route("/notifications/subscribe", methods=["POST"])
    @login_required
    def subscribe_my_notifications():
        result = notifier.subscribe_email(
            g.current_user["email"],
            recipient_role=g.current_user.get("role", "client"),
        )
        flash(result["message"], "info" if result["status"] != "error" else "error")
        return redirect(safe_next_url(request.form.get("next", ""), fallback=url_for("my_bookings")))

    @app.route("/notifications/check-status", methods=["POST"])
    @login_required
    def check_my_notification_status():
        result = notifier.refresh_subscription_status(
            g.current_user["email"],
            recipient_role=g.current_user.get("role", "client"),
        )
        flash(result["message"], "success" if "confirmed" in result["status"] else "info")
        return redirect(safe_next_url(request.form.get("next", ""), fallback=url_for("my_bookings")))

    @app.route("/local-emails")
    def local_emails():
        if not notifier.is_local():
            abort(404)
        emails = store.list_local_emails(limit=60)
        return render_template("local_emails.html", emails=emails)

    @app.route("/local-emails/confirm", methods=["POST"])
    def local_confirm_email():
        if not notifier.is_local():
            abort(404)
        target_email = normalize_email(request.form.get("email", ""))
        target_role = (request.form.get("role") or "client").strip()
        if target_email:
            result = notifier.refresh_subscription_status(target_email, recipient_role=target_role)
            flash(result["message"], "success")
        return redirect(safe_next_url(request.form.get("next", ""), fallback=url_for("local_emails")))

    # --- Admin Routes ---

    @app.route("/admin")
    @admin_required
    def admin_dashboard():
        photographers = store.list_photographers(active_only=False)
        bookings = store.list_bookings_admin()
        today_str = now_ist().strftime("%Y-%m-%d")
        current_ist = now_ist()
        open_slot_count = 0
        for p in photographers:
            open_slot_count += len(
                store.list_slots(p["photographer_id"], status="available", date_from=today_str)
            )
        failed_notifications = [
            b for b in bookings if b.get("notification_status") in ("failed", "partial")
        ]
        return render_template(
            "admin_dashboard.html",
            photographers=photographers,
            bookings_count=len(bookings),
            recent_bookings=bookings[:5],
            open_slot_count=open_slot_count,
            failed_notifications=failed_notifications,
        )

    @app.route("/admin/photographers")
    @admin_required
    def admin_photographers():
        photographers = store.list_photographers(active_only=False)
        return render_template("admin_photographers.html", photographers=photographers)

    def _handle_photographer_form(existing: Optional[Dict[str, Any]] = None):
        preset_images = [
            "/media/images/ananya-cover.jpg",
            "/media/images/marcus-cover.jpg",
            "/media/images/elena-cover.jpg",
            "/media/images/dev-cover.jpg",
            "/media/images/ananya-1.jpg",
            "/media/images/marcus-1.jpg",
            "/media/images/elena-1.jpg",
            "/media/images/dev-1.jpg",
        ]

        if request.method == "POST":
            name = (request.form.get("name") or "").strip()
            email = normalize_email(request.form.get("email", ""))
            public_email = normalize_email(request.form.get("public_email", ""))
            public_phone = (request.form.get("public_phone") or "").strip()
            city = (request.form.get("city") or "").strip()
            tagline = (request.form.get("tagline") or "").strip()
            bio = (request.form.get("bio") or "").strip()
            specialties_raw = (request.form.get("specialties") or "").strip()
            specialties = [s.strip() for s in specialties_raw.split(",") if s.strip()]
            session_rate = (request.form.get("session_rate") or "").strip()
            try:
                duration = int(request.form.get("session_duration_minutes") or 90)
            except ValueError:
                duration = 90
            is_active = request.form.get("is_active") == "on"

            cover_image = (request.form.get("cover_image") or "").strip()
            uploaded_file = request.files.get("cover_upload")
            if uploaded_file and uploaded_file.filename:
                if not is_allowed_image_filename(uploaded_file.filename):
                    flash("Uploaded photo must be PNG, JPG, JPEG, or WEBP.", "error")
                    return (
                        render_template(
                            "admin_photographer_form.html",
                            photographer=existing,
                            preset_images=preset_images,
                        ),
                        400,
                    )
                safe_name = secure_filename(uploaded_file.filename)
                unique_name = f"{secrets.token_hex(4)}_{safe_name}"
                dest_path = upload_dir / unique_name
                uploaded_file.save(dest_path)
                cover_image = f"/media/uploads/{unique_name}"

            if "cover_image" not in request.form and not cover_image:
                cover_image = existing["cover_image"] if existing else ""

            lenses_raw = [
                (request.form.get("lens_1") or "").strip(),
                (request.form.get("lens_2") or "").strip(),
            ]
            lenses = [l for l in lenses_raw if l][:2]
            if not lenses and request.form.get("lenses"):
                lenses = [
                    s.strip()
                    for s in (request.form.get("lenses") or "").split(",")
                    if s.strip()
                ][:2]
            camera_model = (request.form.get("camera_model") or "").strip()
            gear_note = (request.form.get("gear_note") or "").strip()

            existing_by_url = {
                item.get("url"): item
                for item in (existing.get("portfolio_images", []) if existing else [])
                if item.get("url")
            }

            if "portfolio_urls" in request.form:
                portfolio_urls = [
                    u.strip()
                    for u in (request.form.get("portfolio_urls") or "").splitlines()
                    if u.strip()
                ]
                portfolio_images = []
                for u in portfolio_urls:
                    prev = existing_by_url.get(u)
                    if prev:
                        portfolio_images.append(dict(prev))
                    else:
                        portfolio_images.append(
                            {"url": u, "caption": f"Selected work by {name}"}
                        )
            elif existing:
                portfolio_images = existing.get("portfolio_images", [])
            elif cover_image:
                portfolio_images = [
                    {"url": cover_image, "caption": f"Featured session by {name}"}
                ]
            else:
                portfolio_images = []

            if not name or not is_valid_email(email) or not city or not specialties:
                flash(
                    "Name, valid notification email, city, and at least one specialty are required.",
                    "error",
                )
                return (
                    render_template(
                        "admin_photographer_form.html",
                        photographer=existing,
                        preset_images=preset_images,
                    ),
                    400,
                )

            payload: Dict[str, Any] = {
                "name": name,
                "email": email,
                "public_email": public_email,
                "public_phone": public_phone,
                "city": city,
                "tagline": tagline or f"Photography sessions in {city}",
                "bio": bio or f"{name} is a CaptureMoments studio photographer based in {city}.",
                "specialties": specialties,
                "session_rate": session_rate or "₹6,500 / session",
                "session_duration_minutes": max(30, min(duration, 480)),
                "cover_image": cover_image,
                "portfolio_images": portfolio_images,
                "camera_model": camera_model,
                "lenses": lenses,
                "gear_note": gear_note,
                "is_active": is_active,
            }
            if existing:
                payload["photographer_id"] = existing["photographer_id"]
                if existing["email"] != email:
                    payload["sns_subscription_status"] = (
                        "local_pending" if notifier.is_local() else "not_subscribed"
                    )
                    payload["sns_subscription_arn"] = ""

            saved = store.upsert_photographer(payload)
            if not existing or existing["email"] != email:
                sub_res = notifier.subscribe_email(
                    saved["email"], recipient_role="photographer"
                )
                flash(
                    f"Saved profile for {saved['name']}. {sub_res['message']}",
                    "success",
                )
            else:
                flash(f"Updated profile for {saved['name']}.", "success")
            return redirect(url_for("admin_photographers"))

        return render_template(
            "admin_photographer_form.html",
            photographer=existing,
            preset_images=preset_images,
        )

    @app.route("/admin/photographers/new", methods=["GET", "POST"])
    @admin_required
    def admin_photographer_new():
        return _handle_photographer_form(None)

    @app.route("/admin/photographers/<photographer_id>/edit", methods=["GET", "POST"])
    @admin_required
    def admin_photographer_edit(photographer_id: str):
        photographer = store.get_photographer(photographer_id)
        if not photographer:
            abort(404, description="Photographer not found.")
        return _handle_photographer_form(photographer)

    @app.route("/admin/photographers/<photographer_id>/sns-subscribe", methods=["POST"])
    @admin_required
    def admin_photographer_sns_subscribe(photographer_id: str):
        photographer = store.get_photographer(photographer_id)
        if not photographer:
            abort(404)
        res = notifier.subscribe_email(
            photographer["email"], recipient_role="photographer"
        )
        flash(res["message"], "info" if res["status"] != "error" else "error")
        return redirect(url_for("admin_photographers"))

    @app.route("/admin/photographers/<photographer_id>/sns-check", methods=["POST"])
    @admin_required
    def admin_photographer_sns_check(photographer_id: str):
        photographer = store.get_photographer(photographer_id)
        if not photographer:
            abort(404)
        res = notifier.refresh_subscription_status(
            photographer["email"], recipient_role="photographer"
        )
        flash(res["message"], "success" if "confirmed" in res["status"] else "info")
        return redirect(url_for("admin_photographers"))

    @app.route("/admin/schedule")
    @admin_required
    def admin_schedule():
        photographers = store.list_photographers(active_only=False)
        selected_pid = (request.args.get("photographer_id") or "").strip()
        if not selected_pid and photographers:
            selected_pid = photographers[0]["photographer_id"]
        selected_date = (request.args.get("date") or "").strip()

        selected_photographer = (
            store.get_photographer(selected_pid) if selected_pid else None
        )
        slots = (
            store.list_slots(selected_pid, slot_date=selected_date or None)
            if selected_photographer
            else []
        )
        return render_template(
            "admin_schedule.html",
            photographers=photographers,
            selected_photographer=selected_photographer,
            selected_pid=selected_pid,
            selected_date=selected_date,
            slots=slots,
            today_str=date.today().strftime("%Y-%m-%d"),
        )

    @app.route("/admin/schedule/add", methods=["POST"])
    @admin_required
    def admin_schedule_add():
        photographer_id = (request.form.get("photographer_id") or "").strip()
        slot_date = (request.form.get("slot_date") or "").strip()
        start_time = (request.form.get("start_time") or "").strip()
        end_time = (request.form.get("end_time") or "").strip()
        status = (request.form.get("status") or "available").strip()
        notes = (request.form.get("notes") or "").strip()

        try:
            slot = store.add_slot(
                photographer_id=photographer_id,
                slot_date=slot_date,
                start_time=start_time,
                end_time=end_time,
                status=status,
                notes=notes,
            )
            verb = "Blocked" if slot["status"] == "blocked" else "Added available"
            flash(
                f"{verb} slot on {slot['slot_date']} ({slot['start_time']}–{slot['end_time']}).",
                "success",
            )
        except (ValidationError, SlotOverlapError, SlotNotFoundError) as exc:
            flash(str(exc), "error")

        return redirect(
            url_for("admin_schedule", photographer_id=photographer_id, date=slot_date)
        )

    @app.route("/admin/schedule/<photographer_id>/<slot_id>/block", methods=["POST"])
    @admin_required
    def admin_schedule_block(photographer_id: str, slot_id: str):
        try:
            store.set_slot_status(photographer_id, slot_id, "blocked")
            flash("Time slot blocked and removed from client booking.", "info")
        except (SlotProtectedError, SlotNotFoundError, ValidationError) as exc:
            flash(str(exc), "error")
        return redirect(
            safe_next_url(
                request.form.get("next", ""),
                fallback=url_for("admin_schedule", photographer_id=photographer_id),
            )
        )

    @app.route("/admin/schedule/<photographer_id>/<slot_id>/unblock", methods=["POST"])
    @admin_required
    def admin_schedule_unblock(photographer_id: str, slot_id: str):
        try:
            store.set_slot_status(photographer_id, slot_id, "available")
            flash("Time slot unblocked and open for client booking.", "success")
        except (SlotProtectedError, SlotNotFoundError, ValidationError) as exc:
            flash(str(exc), "error")
        return redirect(
            safe_next_url(
                request.form.get("next", ""),
                fallback=url_for("admin_schedule", photographer_id=photographer_id),
            )
        )

    @app.route("/admin/schedule/<photographer_id>/<slot_id>/delete", methods=["POST"])
    @admin_required
    def admin_schedule_delete(photographer_id: str, slot_id: str):
        try:
            store.delete_slot(photographer_id, slot_id)
            flash("Unbooked time slot removed from schedule.", "info")
        except (SlotProtectedError, SlotNotFoundError) as exc:
            flash(str(exc), "error")
        return redirect(
            safe_next_url(
                request.form.get("next", ""),
                fallback=url_for("admin_schedule", photographer_id=photographer_id),
            )
        )

    @app.route("/admin/reservations")
    @admin_required
    def admin_reservations():
        slot_date = (request.args.get("date") or "").strip()
        photographer_id = (request.args.get("photographer_id") or "").strip()
        notification_status = (request.args.get("notification_status") or "").strip()

        photographers = store.list_photographers(active_only=False)
        bookings = store.list_bookings_admin(
            slot_date=slot_date or None,
            photographer_id=photographer_id or None,
            notification_status=notification_status or None,
        )
        return render_template(
            "admin_reservations.html",
            photographers=photographers,
            bookings=bookings,
            slot_date=slot_date,
            photographer_id=photographer_id,
            notification_status=notification_status,
        )

    # --- Error Handlers ---

    @app.errorhandler(400)
    def handle_400(err):
        return (
            render_template(
                "error.html",
                code=400,
                title="Invalid Request",
                message=getattr(err, "description", "Your request could not be processed."),
            ),
            400,
        )

    @app.errorhandler(403)
    def handle_403(err):
        return (
            render_template(
                "error.html",
                code=403,
                title="Access Restricted",
                message=getattr(err, "description", "You do not have permission to view this page."),
            ),
            403,
        )

    @app.errorhandler(404)
    def handle_404(err):
        return (
            render_template(
                "error.html",
                code=404,
                title="Page Not Found",
                message=getattr(err, "description", "The page or session you asked for was not found."),
            ),
            404,
        )

    @app.errorhandler(500)
    def handle_500(err):
        reporter.log_event(
            "error",
            "application_error",
            f"Unhandled server error: {err}",
            {"path": request.path},
        )
        reporter.record_metric("ApplicationError", 1.0)
        return (
            render_template(
                "error.html",
                code=500,
                title="Something Went Wrong",
                message="Our studio server hit an unexpected error. The error has been logged for review.",
            ),
            500,
        )

    # --- CLI Commands ---

    @app.cli.command("create-admin")
    @click.option("--email", prompt=True, help="Admin email address")
    @click.option("--name", prompt="Full name", help="Admin display name")
    @click.option(
        "--password",
        prompt=True,
        hide_input=True,
        confirmation_prompt=True,
        help="Admin password (min 8 characters)",
    )
    def create_admin_command(email: str, name: str, password: str):
        """Create the first (or another) CaptureMoments admin account."""
        clean_email = normalize_email(email)
        if not is_valid_email(clean_email):
            raise click.ClickException("Please enter a valid email address.")
        if len(password) < 8:
            raise click.ClickException("Password must be at least 8 characters long.")
        try:
            user = store.create_user(
                email=clean_email,
                full_name=name.strip(),
                password_hash=hash_password(password),
                role="admin",
            )
            click.echo(f"Admin account created for {user['email']} ({user['full_name']}).")
        except DuplicateEmailError as exc:
            raise click.ClickException(str(exc))

    @app.cli.command("init-aws-tables")
    def init_aws_tables_command():
        """Create the 4 required DynamoDB tables when STORAGE_BACKEND=dynamodb."""
        if not isinstance(store, DynamoStore):
            raise click.ClickException(
                "STORAGE_BACKEND must be 'dynamodb' (or APP_MODE=aws) to create DynamoDB tables."
            )
        created = store.ensure_tables()
        if created:
            click.echo(f"Created DynamoDB tables: {', '.join(created)}")
        else:
            click.echo("All 4 DynamoDB tables already exist.")

    @app.cli.command("seed-demo")
    @click.option("--force", is_flag=True, help="Seed even if photographers already exist.")
    def seed_demo_command(force: bool):
        """Populate fictional demo photographers and future time slots."""
        res = seed_demo_data(store, is_local=notifier.is_local(), force=force)
        click.echo(
            f"Seeded {res['photographers_added']} photographers and {res['slots_added']} future slots."
        )

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5050))
    app.run(host="127.0.0.1", port=port)
