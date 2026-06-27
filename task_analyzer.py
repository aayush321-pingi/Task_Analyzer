import os
import json
import sqlite3
import threading
import time
import uuid
import logging
from datetime import datetime, timedelta, date, timezone
from contextlib import contextmanager
from typing import Optional, List

from fastapi import FastAPI, Depends, HTTPException, status, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, Field, field_validator
from passlib.context import CryptContext
from jose import jwt, JWTError
import uvicorn
from gtts import gTTS
import pyttsx3
engine=pyttsx3.init()
def friday_speak(text):

    try:

        engine.say(text)

        engine.runAndWait()

    except:

        pass

# Static folder configuration
static_dir = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "static"
)

os.makedirs(
    os.path.join(static_dir, "tts"),
    exist_ok=True
)
def generate_tts(text, filename):
    tts = gTTS(text=text, lang='en')
    out_path = os.path.join(static_dir, 'tts', filename)
    tts.save(out_path)
    return '/static/tts/' + filename

try:
    from pywebpush import webpush, WebPushException
    WEBPUSH_AVAILABLE = True
except ImportError:
    WEBPUSH_AVAILABLE = False

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

JWT_SECRET = os.environ.get("JWT_SECRET", "dev-secret-change-this-in-production-" + uuid.uuid4().hex)
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = 60 * 24 * 14  # 14 days

DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "task_analyzer.db"))

VAPID_CLAIMS_EMAIL = os.environ.get("VAPID_CLAIMS_EMAIL", "mailto:admin@taskanalyzer.app")

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("task_analyzer")

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login", auto_error=False)

DAY_NAMES = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]

# ---------------------------------------------------------------------------
# VAPID keys (Web Push) — generate once and persist to disk if not provided
# ---------------------------------------------------------------------------

VAPID_KEY_FILE = os.path.join(os.path.dirname(DB_PATH), "vapid_keys.json")


def _load_or_create_vapid_keys():
    env_priv = os.environ.get("VAPID_PRIVATE_KEY")
    env_pub = os.environ.get("VAPID_PUBLIC_KEY")
    if env_priv and env_pub:
        return env_priv, env_pub

    if os.path.exists(VAPID_KEY_FILE):
        with open(VAPID_KEY_FILE, "r") as f:
            data = json.load(f)
            return data["private_key"], data["public_key"]

    if not WEBPUSH_AVAILABLE:
        return None, None

    try:
        from py_vapid import Vapid02
        import base64

        vapid = Vapid02()
        vapid.generate_keys()
        priv_pem = vapid.private_pem().decode("utf-8")
        # Raw public key bytes -> base64url (what the browser PushManager needs)
        raw_pub = vapid.public_key.public_bytes(
            encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.X962,
            format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.UncompressedPoint,
        )
        pub_b64 = base64.urlsafe_b64encode(raw_pub).decode("utf-8").rstrip("=")

        with open(VAPID_KEY_FILE, "w") as f:
            json.dump({"private_key": priv_pem, "public_key": pub_b64}, f)

        return priv_pem, pub_b64
    except Exception as e:
        log.warning(f"Could not auto-generate VAPID keys ({e}). Web Push disabled; in-app alerts still work.")
        return None, None


VAPID_PRIVATE_KEY, VAPID_PUBLIC_KEY = _load_or_create_vapid_keys()

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

_local = threading.local()


def get_db():
    if not hasattr(_local, "conn"):
        _local.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _local.conn.row_factory = sqlite3.Row
        _local.conn.execute("PRAGMA foreign_keys = ON")
    return _local.conn


@contextmanager
def db_cursor(commit=False):
    conn = get_db()
    cur = conn.cursor()
    try:
        yield cur
        if commit:
            conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()


def init_db():
    with db_cursor(commit=True) as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                hashed_password TEXT NOT NULL,
                created_at TEXT NOT NULL,
                timezone TEXT DEFAULT 'UTC'
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS weeks (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                week_start TEXT NOT NULL,   -- ISO date of the Sunday that started this week
                created_at TEXT NOT NULL,
                UNIQUE(user_id, week_start)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS tasks (
                id TEXT PRIMARY KEY,
                week_id TEXT NOT NULL REFERENCES weeks(id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                unit TEXT DEFAULT 'min',
                category TEXT DEFAULT 'General',
                reminder_time TEXT,
                task_type TEXT DEFAULT 'normal',
                video_url TEXT,
                pdf_url TEXT,
                website_url TEXT,
                priority TEXT DEFAULT 'medium',
                voice_reminder INTEGER DEFAULT 0,
                deadline_date TEXT,
                created_at TEXT NOT NULL,
                archived INTEGER DEFAULT 0
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS daily_targets (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
                day_index INTEGER NOT NULL,        -- 0=Sun .. 6=Sat
                day_date TEXT NOT NULL,             -- ISO date
                target_value REAL NOT NULL,
                progress_value REAL DEFAULT 0,
                status TEXT DEFAULT 'pending',      -- pending | done | missed
                completed_at TEXT,
                reminder_sent INTEGER DEFAULT 0,
                final_alert_sent INTEGER DEFAULT 0,
                UNIQUE(task_id, day_index)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS push_subscriptions (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                endpoint TEXT NOT NULL,
                p256dh TEXT NOT NULL,
                auth TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(user_id, endpoint)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS notifications (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                kind TEXT NOT NULL,                 -- reminder | final_alert | info
                task_id TEXT,
                created_at TEXT NOT NULL,
                read INTEGER DEFAULT 0
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_targets_date ON daily_targets(day_date)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_tasks_user ON tasks(user_id)")
        try:
            cur.execute("ALTER TABLE tasks ADD COLUMN task_type TEXT DEFAULT 'normal'")
        except:
            pass

        try:
            cur.execute("ALTER TABLE tasks ADD COLUMN video_url TEXT")
        except:
            pass

        try:
            cur.execute("ALTER TABLE tasks ADD COLUMN pdf_url TEXT")
        except:
             pass

        try:
            cur.execute("ALTER TABLE tasks ADD COLUMN priority TEXT DEFAULT 'medium'")
        except:
            pass

        try:
            cur.execute("ALTER TABLE tasks ADD COLUMN voice_reminder INTEGER DEFAULT 0")
        except:
            pass

        try:
            cur.execute("ALTER TABLE tasks ADD COLUMN deadline_date TEXT")
        except:
            pass

        try:
            cur.execute("ALTER TABLE tasks ADD COLUMN website_url TEXT")
        except:
            pass
        cur.execute("CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id, read)")


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

class SignupRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    email: str = Field(min_length=3, max_length=200)
    password: str = Field(min_length=6, max_length=128)
    timezone: str = "UTC"

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v):
        return v.strip().lower()


class LoginRequest(BaseModel):
    email: str
    password: str


class DailyTargetIn(BaseModel):
    day_index: int = Field(ge=0, le=6)   # 0=Sun .. 6=Sat
    target_value: float = Field(gt=0)

  # must cover the 7 days, custom per day

class TaskCreate(BaseModel):

    title: str

    unit: str = "min"

    category: str = "General"

    reminder_time: Optional[str] = None

    task_type: str = "normal"

    video_url: Optional[str] = None

    pdf_url: Optional[str] = None

    website_url: Optional[str] = None

    priority: str = "medium"

    voice_reminder: bool = False

    deadline_date: Optional[str] = None

    daily_targets: List[DailyTargetIn]
    @field_validator("daily_targets")
    @classmethod
    def validate_week_coverage(cls, v):
        if len(v) != 7:
            raise ValueError("daily_targets must include exactly 7 entries (one per day, Sun-Sat)")
        days = sorted(d.day_index for d in v)
        if days != list(range(7)):
            raise ValueError("daily_targets must cover day_index 0..6 exactly once each")
        return v

    @field_validator("reminder_time")
    @classmethod
    def validate_time(cls, v):
        if v is None:
            return v
        try:
            h, m = v.split(":")
            h, m = int(h), int(m)
            assert 0 <= h <= 23 and 0 <= m <= 59
        except Exception:
            raise ValueError("reminder_time must be in HH:MM 24h format")
        return v


class ProgressUpdate(BaseModel):
    day_date: str               # ISO date this progress applies to
    progress_value: float = Field(ge=0)
    set_absolute: bool = True   # True: progress_value is the new total. False: increment by progress_value


class PushSubscribeRequest(BaseModel):
    endpoint: str
    keys: dict   # {"p256dh": ..., "auth": ...}


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def create_access_token(user_id: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRE_MINUTES)
    payload = {"sub": user_id, "exp": expire}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> str:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return user_id
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


def get_current_user(token: str = Depends(oauth2_scheme)) -> sqlite3.Row:
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    user_id = decode_token(token)
    with db_cursor() as cur:
        cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        user = cur.fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


# ---------------------------------------------------------------------------
# Domain helpers
# ---------------------------------------------------------------------------

def get_week_start(d: date) -> date:
    """Return the Sunday on/before date d."""
    # Python weekday(): Monday=0 .. Sunday=6. We want Sunday-indexed weeks.
    offset = (d.weekday() + 1) % 7  # days since most recent Sunday
    return d - timedelta(days=offset)


def day_date_for_index(week_start: date, day_index: int) -> date:
    return week_start + timedelta(days=day_index)


def settle_past_targets(user_id: str, today: date):
    """
    Auto-mark any 'pending' daily_targets whose day_date is strictly before
    today as 'missed'. This is the automatic right/wrong settlement —
    done = right (already 'done'), not-done-by-end-of-day = wrong (missed).
    """
    today_iso = today.isoformat()
    with db_cursor(commit=True) as cur:
        cur.execute("""
            UPDATE daily_targets
            SET status = 'missed'
            WHERE status = 'pending'
              AND day_date < ?
              AND task_id IN (SELECT id FROM tasks WHERE user_id = ?)
        """, (today_iso, user_id))


def push_notification(user_id: str, title: str, body: str, kind: str, task_id: Optional[str] = None):
    """Store an in-app notification and attempt Web Push delivery."""
    notif_id = str(uuid.uuid4())
    with db_cursor(commit=True) as cur:
        cur.execute("""
            INSERT INTO notifications (id, user_id, title, body, kind, task_id, created_at, read)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0)
        """, (notif_id, user_id, title, body, kind, task_id, datetime.now(timezone.utc).isoformat()))

    if WEBPUSH_AVAILABLE and VAPID_PRIVATE_KEY:
        with db_cursor() as cur:
            cur.execute("SELECT * FROM push_subscriptions WHERE user_id = ?", (user_id,))
            subs = cur.fetchall()
        payload = json.dumps({"title": title, "body": body, "kind": kind, "task_id": task_id})
        for sub in subs:
            try:
                webpush(
                    subscription_info={
                        "endpoint": sub["endpoint"],
                        "keys": {"p256dh": sub["p256dh"], "auth": sub["auth"]},
                    },
                    data=payload,
                    vapid_private_key=VAPID_PRIVATE_KEY,
                    vapid_claims={"sub": VAPID_CLAIMS_EMAIL},
                )
            except WebPushException as e:
                log.warning(f"Web push failed for sub {sub['id']}: {e}")
                if "410" in str(e) or "404" in str(e):
                    with db_cursor(commit=True) as cur:
                        cur.execute("DELETE FROM push_subscriptions WHERE id = ?", (sub["id"],))


def serialize_task_with_targets(task_row, targets_rows):
    return {
        "id": task_row["id"],
        "title": task_row["title"],
        "unit": task_row["unit"],
        "category": task_row["category"],
        "reminder_time": task_row["reminder_time"],
        "task_type": task_row["task_type"],

        "video_url": task_row["video_url"],

        "pdf_url": task_row["pdf_url"],

        "priority": task_row["priority"],

        "voice_reminder": bool(task_row["voice_reminder"]),

        "deadline_date": task_row["deadline_date"],
        "archived": bool(task_row["archived"]),
        "daily_targets": [
            {
                "day_index": t["day_index"],
                "day_name": DAY_NAMES[t["day_index"]],
                "day_date": t["day_date"],
                "target_value": t["target_value"],
                "progress_value": t["progress_value"],
                "status": t["status"],
                "completed_at": t["completed_at"],
            }
            for t in targets_rows
        ],
    }


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(title="Daily Task Analyzer API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup():
    init_db()
    log.info(f"Database ready at {DB_PATH}")
    log.info(f"Web Push available: {WEBPUSH_AVAILABLE and bool(VAPID_PRIVATE_KEY)}")
    _start_scheduler()


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@app.post("/auth/signup", status_code=201)
def signup(payload: SignupRequest):
    with db_cursor() as cur:
        cur.execute("SELECT id FROM users WHERE email = ?", (payload.email,))
        if cur.fetchone():
            raise HTTPException(status_code=409, detail="An account with this email already exists")

    user_id = str(uuid.uuid4())
    with db_cursor(commit=True) as cur:
        cur.execute("""
            INSERT INTO users (id, email, name, hashed_password, created_at, timezone)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (user_id, payload.email, payload.name.strip(), hash_password(payload.password),
              datetime.now(timezone.utc).isoformat(), payload.timezone))

    token = create_access_token(user_id)
    return {"access_token": token, "token_type": "bearer", "user": {"id": user_id, "name": payload.name, "email": payload.email}}


@app.post("/auth/login")
def login(payload: LoginRequest):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM users WHERE email = ?", (payload.email.strip().lower(),))
        user = cur.fetchone()
    if not user or not verify_password(payload.password, user["hashed_password"]):
        raise HTTPException(status_code=401, detail="Incorrect email or password")

    token = create_access_token(user["id"])
    return {"access_token": token, "token_type": "bearer", "user": {"id": user["id"], "name": user["name"], "email": user["email"]}}


@app.get("/auth/me")
def me(user=Depends(get_current_user)):
    return {"id": user["id"], "name": user["name"], "email": user["email"], "timezone": user["timezone"]}


@app.get("/auth/vapid-public-key")
def vapid_public_key():
    if not VAPID_PUBLIC_KEY:
        return {"available": False, "key": None}
    return {"available": True, "key": VAPID_PUBLIC_KEY}


# Convenience endpoint for local/demo use: create or return a guest/demo user and token.
@app.get("/auth/guest")
def guest_auth():
    with db_cursor() as cur:
        cur.execute("SELECT * FROM users WHERE email = ?", ("demo@local",))
        row = cur.fetchone()
    if not row:
        user_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        with db_cursor(commit=True) as cur:
            cur.execute("INSERT INTO users (id, email, name, hashed_password, created_at, timezone) VALUES (?, ?, ?, ?, ?, ?)",
                        (user_id, "demo@local", "Demo User", hash_password("demo"), now, "UTC"))
        user = {"id": user_id, "email": "demo@local", "name": "Demo User", "timezone": "UTC"}
    else:
        user = {"id": row["id"], "email": row["email"], "name": row["name"], "timezone": row("timezone", "UTC")}

    token = create_access_token(user["id"])
    return {"access_token": token, "token_type": "bearer", "user": user}


# ---------------------------------------------------------------------------
# Push subscription routes
# ---------------------------------------------------------------------------

@app.post("/push/subscribe", status_code=201)
def push_subscribe(payload: PushSubscribeRequest, user=Depends(get_current_user)):
    sub_id = str(uuid.uuid4())
    with db_cursor(commit=True) as cur:
        cur.execute("""
            INSERT INTO push_subscriptions (id, user_id, endpoint, p256dh, auth, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, endpoint) DO UPDATE SET p256dh=excluded.p256dh, auth=excluded.auth
        """, (sub_id, user["id"], payload.endpoint, payload.keys.get("p256dh"), payload.keys.get("auth"),
              datetime.now(timezone.utc).isoformat()))
    return {"status": "subscribed"}


@app.post("/push/unsubscribe")
def push_unsubscribe(payload: PushSubscribeRequest, user=Depends(get_current_user)):
    with db_cursor(commit=True) as cur:
        cur.execute("DELETE FROM push_subscriptions WHERE user_id = ? AND endpoint = ?", (user["id"], payload.endpoint))
    return {"status": "unsubscribed"}


# ---------------------------------------------------------------------------
# Week / Task routes
# ---------------------------------------------------------------------------

@app.get("/weeks/current")
def get_current_week(user=Depends(get_current_user)):
    today = date.today()
    week_start = get_week_start(today)
    settle_past_targets(user["id"], today)

    with db_cursor() as cur:
        cur.execute("SELECT * FROM weeks WHERE user_id = ? AND week_start = ?", (user["id"], week_start.isoformat()))
        week = cur.fetchone()

    if not week:
        return {
            "week_start": week_start.isoformat(),
            "exists": False,
            "tasks": [],
            "is_sunday": today.weekday() == 6,
        }

    with db_cursor() as cur:
        cur.execute("SELECT * FROM tasks WHERE week_id = ? AND archived = 0 ORDER BY created_at", (week["id"],))
        tasks = cur.fetchall()
        result_tasks = []
        for t in tasks:
            cur.execute("SELECT * FROM daily_targets WHERE task_id = ? ORDER BY day_index", (t["id"],))
            targets = cur.fetchall()
            result_tasks.append(serialize_task_with_targets(t, targets))

    return {
        "week_id": week["id"],
        "week_start": week_start.isoformat(),
        "exists": True,
        "tasks": result_tasks,
        "is_sunday": today.weekday() == 6,
        "today": today.isoformat(),
    }


@app.post("/weeks/current/tasks", status_code=201)
def create_task_for_current_week(payload: TaskCreate, user=Depends(get_current_user)):
    today = date.today()
    week_start = get_week_start(today)

    with db_cursor(commit=True) as cur:
        cur.execute("SELECT * FROM weeks WHERE user_id = ? AND week_start = ?", (user["id"], week_start.isoformat()))
        week = cur.fetchone()
        if not week:
            week_id = str(uuid.uuid4())
            cur.execute("INSERT INTO weeks (id, user_id, week_start, created_at) VALUES (?, ?, ?, ?)",
                        (week_id, user["id"], week_start.isoformat(), datetime.now(timezone.utc).isoformat()))
        else:
            week_id = week["id"]

        task_id = str(uuid.uuid4())
        cur.execute("""
            INSERT INTO tasks (id, week_id, user_id, title, unit, category, reminder_time,task_type,video_url,pdf_url,priority,voice_reminder,deadline_date, created_at, archived)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
        """, (task_id, week_id, user["id"], payload.title.strip(), payload.unit, payload.category,
              payload.reminder_time, payload.task_type, payload.video_url, payload.pdf_url, payload.priority, payload.voice_reminder, payload.deadline_date, datetime.now(timezone.utc).isoformat()))

        for dt in payload.daily_targets:
            day_date = day_date_for_index(week_start, dt.day_index)
            target_id = str(uuid.uuid4())
            status_val = "missed" if day_date < today else "pending"
            cur.execute("""
                INSERT INTO daily_targets (id, task_id, day_index, day_date, target_value, progress_value, status)
                VALUES (?, ?, ?, ?, ?, 0, ?)
            """, (target_id, task_id, dt.day_index, day_date.isoformat(), dt.target_value, status_val))

        cur.execute("SELECT * FROM tasks WHERE id = ?", (task_id,))
        task_row = cur.fetchone()
        cur.execute("SELECT * FROM daily_targets WHERE task_id = ? ORDER BY day_index", (task_id,))
        targets_rows = cur.fetchall()

    return serialize_task_with_targets(task_row, targets_rows)


@app.delete("/tasks/{task_id}")
def archive_task(task_id: str, user=Depends(get_current_user)):
    with db_cursor(commit=True) as cur:
        cur.execute("SELECT id FROM tasks WHERE id = ? AND user_id = ?", (task_id, user["id"]))
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Task not found")
        cur.execute("UPDATE tasks SET archived = 1 WHERE id = ?", (task_id,))
    return {"status": "archived"}


@app.post("/tasks/{task_id}/progress")
def update_progress(task_id: str, payload: ProgressUpdate, user=Depends(get_current_user)):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM tasks WHERE id = ? AND user_id = ?", (task_id, user["id"]))
        task = cur.fetchone()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    with db_cursor() as cur:
        cur.execute("SELECT * FROM daily_targets WHERE task_id = ? AND day_date = ?", (task_id, payload.day_date))
        target = cur.fetchone()
    if not target:
        raise HTTPException(status_code=404, detail="No target set for this task on this date")
    if target["status"] == "missed":
        raise HTTPException(status_code=400, detail="This day has already closed and was marked missed")

    new_progress = payload.progress_value if payload.set_absolute else target["progress_value"] + payload.progress_value
    new_progress = max(0, new_progress)
    new_status = "done" if new_progress >= target["target_value"] else "pending"
    completed_at = datetime.now(timezone.utc).isoformat() if new_status == "done" else None
    #friday_speak(f"Excellent. Task {task['title']} completed.")

    with db_cursor(commit=True) as cur:
        cur.execute("""
            UPDATE daily_targets
            SET progress_value = ?, status = ?, completed_at = ?
            WHERE id = ?
        """, (new_progress, new_status, completed_at, target["id"]))
        cur.execute("SELECT * FROM daily_targets WHERE id = ?", (target["id"],))
        updated = cur.fetchone()

    if new_status == "done" and target["status"] != "done":
        friday_speak(f"Excellent. Task {task['title']} completed.")

        push_notification(
            user["id"],
            title="Task completed ✓",
            body=f'"{task["title"]}" marked done for {payload.day_date}.',
            kind="info",
            task_id=task_id,
        )

    return {
        "task_id": task_id,
        "day_date": updated["day_date"],
        "progress_value": updated["progress_value"],
        "target_value": updated["target_value"],
        "status": updated["status"],
        "completed_at": updated["completed_at"],
    }


# ---------------------------------------------------------------------------
# Analytics routes
# ---------------------------------------------------------------------------

@app.get("/analytics/week")
def weekly_analytics(week_start: Optional[str] = None, user=Depends(get_current_user)):
    """
    Returns per-day aggregate target vs actual, plus pass/fail counts —
    the data source for the weekly bar/line chart.
    """
    today = date.today()
    settle_past_targets(user["id"], today)

    ws = date.fromisoformat(week_start) if week_start else get_week_start(today)
    ws = get_week_start(ws)

    with db_cursor() as cur:
        cur.execute("SELECT id FROM weeks WHERE user_id = ? AND week_start = ?", (user["id"], ws.isoformat()))
        week = cur.fetchone()

    days = []
    if not week:
        for i in range(7):
            d = day_date_for_index(ws, i)
            days.append({
                "day_index": i, "day_name": DAY_NAMES[i], "day_date": d.isoformat(),
                "target_total": 0, "progress_total": 0, "done_count": 0,
                "missed_count": 0, "pending_count": 0, "completion_pct": 0,
            })
        return {"week_start": ws.isoformat(), "days": days, "summary": _empty_summary()}

    with db_cursor() as cur:
        for i in range(7):
            d = day_date_for_index(ws, i)
            cur.execute("""
                SELECT dt.target_value, dt.progress_value, dt.status
                FROM daily_targets dt
                JOIN tasks t ON t.id = dt.task_id
                WHERE t.week_id = ? AND dt.day_index = ? AND t.archived = 0
            """, (week["id"], i))
            rows = cur.fetchall()
            target_total = sum(r["target_value"] for r in rows)
            progress_total = sum(min(r["progress_value"], r["target_value"]) for r in rows)
            done_count = sum(1 for r in rows if r["status"] == "done")
            missed_count = sum(1 for r in rows if r["status"] == "missed")
            pending_count = sum(1 for r in rows if r["status"] == "pending")
            completion_pct = round((progress_total / target_total) * 100, 1) if target_total > 0 else 0

            days.append({
                "day_index": i,
                "day_name": DAY_NAMES[i],
                "day_date": d.isoformat(),
                "target_total": target_total,
                "progress_total": progress_total,
                "done_count": done_count,
                "missed_count": missed_count,
                "pending_count": pending_count,
                "completion_pct": completion_pct,
            })

    total_tasks_logged = sum(d["done_count"] + d["missed_count"] + d["pending_count"] for d in days)
    total_done = sum(d["done_count"] for d in days)
    total_missed = sum(d["missed_count"] for d in days)
    pass_rate = round((total_done / (total_done + total_missed)) * 100, 1) if (total_done + total_missed) > 0 else 0

    summary = {
        "total_done": total_done,
        "total_missed": total_missed,
        "total_pending": sum(d["pending_count"] for d in days),
        "pass_rate_pct": pass_rate,
        "best_day": max(days, key=lambda d: d["completion_pct"])["day_name"] if days else None,
    }

    return {"week_start": ws.isoformat(), "days": days, "summary": summary}


def _empty_summary():
    return {"total_done": 0, "total_missed": 0, "total_pending": 0, "pass_rate_pct": 0, "best_day": None}


@app.get("/analytics/streak")
def get_streak(user=Depends(get_current_user)):
    """Current consecutive-day streak where ALL tasks for that day were done."""
    today = date.today()
    settle_past_targets(user["id"], today)

    with db_cursor() as cur:
        cur.execute("""
            SELECT dt.day_date,
                   SUM(CASE WHEN dt.status = 'done' THEN 1 ELSE 0 END) as done,
                   COUNT(*) as total
            FROM daily_targets dt
            JOIN tasks t ON t.id = dt.task_id
            WHERE t.user_id = ? AND dt.day_date < ? AND t.archived = 0
            GROUP BY dt.day_date
            ORDER BY dt.day_date DESC
        """, (user["id"], today.isoformat()))
        rows = cur.fetchall()

    streak = 0
    for r in rows:
        if r["total"] > 0 and r["done"] == r["total"]:
            streak += 1
        else:
            break

    return {"current_streak": streak}


@app.get("/analytics/history")
def history(weeks: int = 4, user=Depends(get_current_user)):
    """Pass-rate trend across the last N weeks for longer-range charting."""
    today = date.today()
    current_ws = get_week_start(today)
    out = []
    for i in range(weeks - 1, -1, -1):
        ws = current_ws - timedelta(days=7 * i)
        data = weekly_analytics(week_start=ws.isoformat(), user=user)
        out.append({"week_start": ws.isoformat(), "summary": data["summary"]})
    return {"weeks": out}


@app.get("/analytics/ai-insights")
def ai_insights(user=Depends(get_current_user)):

    data = weekly_analytics(user=user)

    days = data["days"]

    best_day = max(
        days,
        key=lambda x: x["completion_pct"]
    )

    worst_day = min(
        days,
        key=lambda x: x["completion_pct"]
    )

    score = data["summary"]["pass_rate_pct"]

    if score >= 90:
        grade = "A+"
    elif score >= 80:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 60:
        grade = "C"
    else:
        grade = "D"

    return {

        "best_day": best_day["day_name"],

        "worst_day": worst_day["day_name"],

        "pass_rate": score,

        "grade": grade,

        "total_done":
        data["summary"]["total_done"],

        "total_missed":
        data["summary"]["total_missed"]

    }

@app.get("/tasks/{task_id}/resource")
def open_resource(
task_id:str,
user=Depends(get_current_user)
):

    with db_cursor() as cur:

        cur.execute(
        "SELECT * FROM tasks WHERE id=?",
        (task_id,)
        )

        task = cur.fetchone()

    if not task:

        raise HTTPException(
        404,
        "Task not found"
        )

    return {

        "task_type":
        task["task_type"],

        "video_url":
        task["video_url"],

        "pdf_url":
        task["pdf_url"]

    }



# ---------------------------------------------------------------------------
# Notifications routes
# ---------------------------------------------------------------------------

@app.get("/notifications")
def list_notifications(unread_only: bool = False, limit: int = 50, user=Depends(get_current_user)):
    query = "SELECT * FROM notifications WHERE user_id = ?"
    params = [user["id"]]
    if unread_only:
        query += " AND read = 0"
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    with db_cursor() as cur:
        cur.execute(query, params)
        rows = cur.fetchall()
    return [
        {"id": r["id"], "title": r["title"], "body": r["body"], "kind": r["kind"],
         "task_id": r["task_id"], "created_at": r["created_at"], "read": bool(r["read"])}
        for r in rows
    ]


@app.post("/notifications/{notif_id}/read")
def mark_notification_read(notif_id: str, user=Depends(get_current_user)):
    with db_cursor(commit=True) as cur:
        cur.execute("UPDATE notifications SET read = 1 WHERE id = ? AND user_id = ?", (notif_id, user["id"]))
    return {"status": "ok"}


@app.post("/notifications/read-all")
def mark_all_read(user=Depends(get_current_user)):
    with db_cursor(commit=True) as cur:
        cur.execute("UPDATE notifications SET read = 1 WHERE user_id = ? AND read = 0", (user["id"],))
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Background scheduler — reminders + end-of-day final alerts + auto-settle
# ---------------------------------------------------------------------------

def _scheduler_loop():
    last_settle_date = None
    while True:
        try:
            now = datetime.now(timezone.utc)
            now_local = datetime.now()  # naive local time of the server; per-user tz handling can be added via user["timezone"]
            today = now_local.date()
            hhmm = now_local.strftime("%H:%M")

            with db_cursor() as cur:
                cur.execute("SELECT DISTINCT user_id FROM tasks")
                user_ids = [r["user_id"] for r in cur.fetchall()]

            # Daily settlement (auto right/wrong) — run once per date change
            if last_settle_date != today:
                for uid in user_ids:
                    settle_past_targets(uid, today)
                last_settle_date = today

            # Fixed-time reminders
            with db_cursor() as cur:
                cur.execute("""
                    SELECT dt.*, t.title, t.reminder_time, t.user_id
                    FROM daily_targets dt
                    JOIN tasks t ON t.id = dt.task_id
                    WHERE t.reminder_time = ? AND dt.day_date = ? AND dt.status = 'pending' AND dt.reminder_sent = 0 AND t.archived = 0
                """, (hhmm, today.isoformat()))
                due_reminders = cur.fetchall()

            for r in due_reminders:
                friday_speak(f"Reminder. Complete task {r['title']}")
                push_notification(
                    r["user_id"],
                    title="Task reminder ⏰",
                    body=f'Time to work on "{r["title"]}" — {r["progress_value"]}/{r["target_value"]} done today.',
                    kind="reminder",
                    task_id=r["task_id"],
                )
                
                with db_cursor(commit=True) as cur:
                    cur.execute("UPDATE daily_targets SET reminder_sent = 1 WHERE id = ?", (r["id"],))

            # End-of-day final alert at 23:00 local for anything still pending
            if hhmm == "23:00":
                with db_cursor() as cur:
                    cur.execute("""
                        SELECT dt.*, t.title, t.user_id
                        FROM daily_targets dt
                        JOIN tasks t ON t.id = dt.task_id
                        WHERE dt.day_date = ? AND dt.status = 'pending' AND dt.final_alert_sent = 0 AND t.archived = 0
                    """, (today.isoformat(),))
                    due_final = cur.fetchall()

                for r in due_final:
                    push_notification(
                        r["user_id"],
                        title="Last call tonight ⚠️",
                        body=f'"{r["title"]}" is still not done ({r["progress_value"]}/{r["target_value"]}). It will be marked missed at midnight.',
                        kind="final_alert",
                        task_id=r["task_id"],
                    )
                    with db_cursor(commit=True) as cur:
                        cur.execute("UPDATE daily_targets SET final_alert_sent = 1 WHERE id = ?", (r["id"],))

        except Exception as e:
            log.error(f"Scheduler loop error: {e}")

        time.sleep(60)  # check once a minute — fine granularity for HH:MM matching


_scheduler_thread = None


def _start_scheduler():
    global _scheduler_thread
    if _scheduler_thread is None:
        _scheduler_thread = threading.Thread(target=_scheduler_loop, daemon=True)
        _scheduler_thread.start()
        log.info("Background scheduler started (reminders, final alerts, auto-settlement)")


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok", "time": datetime.now(timezone.utc).isoformat(), "webpush": WEBPUSH_AVAILABLE and bool(VAPID_PRIVATE_KEY)}


if __name__ == "__main__":
    def _run_with_port_fallback():
        base_port = int(os.environ.get("PORT", 8000))
        max_tries = 10
        for offset in range(max_tries):
            port = base_port + offset
            try:
                log.info(f"Attempting to start server on port {port}")
                uvicorn.run("task_analyzer:app", host="0.0.0.0", port=port, reload=False)
                return
            except OSError as e:
                log.warning(f"Port {port} unavailable: {e}")
                if offset == max_tries - 1:
                    log.error(f"Could not bind to any port in range {base_port}-{base_port+max_tries-1}")
                    raise

    _run_with_port_fallback()
