import os
import random
import sqlite3
import secrets
import time
from datetime import datetime, timedelta
from functools import wraps
from io import BytesIO
from uuid import uuid4

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session, jsonify, send_from_directory
)

from flask_socketio import SocketIO, emit, join_room
from flask_wtf.csrf import CSRFProtect, validate_csrf
from wtforms.validators import ValidationError
from werkzeug.security import generate_password_hash, check_password_hash

from PIL import Image, ImageOps, UnidentifiedImageError


# ==================================================
# CONFIGURATION
# ==================================================

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "anime_world.db")
AVATAR_DIR = os.path.join(BASE_DIR, "uploads", "avatars")

MAX_AVATAR_SIZE = 2 * 1024 * 1024
MAX_IMAGE_PIXELS = 20_000_000

os.makedirs(AVATAR_DIR, exist_ok=True)

SECRET_KEY = os.environ.get("SECRET_KEY")

if not SECRET_KEY:
    SECRET_KEY = secrets.token_hex(32)
    print("WARNING: SECRET_KEY is temporary.")
    print("Set a permanent SECRET_KEY before publishing the website.")

app = Flask(__name__)

app.config.update(
    SECRET_KEY=SECRET_KEY,
    MAX_CONTENT_LENGTH=MAX_AVATAR_SIZE + 256 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
    WTF_CSRF_ENABLED=True,
    WTF_CSRF_TIME_LIMIT=3600
)

csrf = CSRFProtect(app)

socketio = SocketIO(
    app,
    cors_allowed_origins=None
)

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


# ==================================================
# DATABASE
# ==================================================

def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def current_time():
    return datetime.utcnow().isoformat()


def init_db():

    with get_db() as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                avatar TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
        """)

        columns = [
            row["name"]
            for row in db.execute("PRAGMA table_info(users)")
        ]

        if "avatar" not in columns:
            db.execute(
                "ALTER TABLE users ADD COLUMN avatar TEXT DEFAULT ''"
            )

        db.execute("""
            CREATE TABLE IF NOT EXISTS reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                anime_title TEXT NOT NULL,
                rating INTEGER NOT NULL,
                review TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reporter_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                identity TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                attempted_at REAL NOT NULL
            )
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_login_attempts
            ON login_attempts(identity, ip_address, attempted_at)
        """)

        db.commit()


init_db()


# ==================================================
# LOGIN ATTEMPT LIMITS
# ==================================================

MAX_LOGIN_ATTEMPTS = 5
LOGIN_WINDOW = 15 * 60


def login_is_limited(identity, ip_address):

    cutoff = time.time() - LOGIN_WINDOW

    with get_db() as db:

        db.execute(
            "DELETE FROM login_attempts WHERE attempted_at < ?",
            (cutoff,)
        )

        row = db.execute("""
            SELECT COUNT(*) AS total
            FROM login_attempts
            WHERE identity = ?
            AND ip_address = ?
            AND attempted_at > ?
        """, (
            identity.lower(),
            ip_address,
            cutoff
        )).fetchone()

    return row["total"] >= MAX_LOGIN_ATTEMPTS


def record_login_failure(identity, ip_address):

    with get_db() as db:

        db.execute("""
            INSERT INTO login_attempts
            (identity, ip_address, attempted_at)
            VALUES (?, ?, ?)
        """, (
            identity.lower(),
            ip_address,
            time.time()
        ))

        db.commit()


def clear_login_attempts(identity, ip_address):

    with get_db() as db:

        db.execute("""
            DELETE FROM login_attempts
            WHERE identity = ?
            AND ip_address = ?
        """, (
            identity.lower(),
            ip_address
        ))

        db.commit()


# ==================================================
# LOGIN PROTECTION
# ==================================================

def login_required(view):

    @wraps(view)
    def wrapped(*args, **kwargs):

        user_id = session.get("user_id")

        if not user_id:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))

        with get_db() as db:
            user = db.execute(
                "SELECT id FROM users WHERE id = ?",
                (user_id,)
            ).fetchone()

        if not user:
            session.clear()
            flash("Please log in again.", "warning")
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped
# ==================================================
# REGISTRATION
# ==================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(username) < 3 or len(username) > 25:
            flash("Username must be between 3 and 25 characters.", "danger")
            return redirect(url_for("register"))

        if not username.replace("_", "").isalnum():
            flash("Username can only contain letters, numbers and underscores.", "danger")
            return redirect(url_for("register"))

        if "@" not in email or len(email) > 120:
            flash("Enter a valid email address.", "danger")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Your passwords do not match.", "danger")
            return redirect(url_for("register"))

        with get_db() as db:

            existing = db.execute("""
                SELECT id FROM users
                WHERE username = ? OR email = ?
            """, (username, email)).fetchone()

            if existing:
                flash("That username or email is already registered.", "danger")
                return redirect(url_for("register"))

            db.execute("""
                INSERT INTO users
                (username, email, password_hash, avatar, created_at)
                VALUES (?, ?, ?, '', ?)
            """, (
                username,
                email,
                generate_password_hash(password),
                current_time()
            ))

            db.commit()

        flash("Account created successfully! You can now log in.", "success")
        return redirect(url_for("login"))

    return render_template("auth.html", mode="register")


# ==================================================
# LOGIN
# ==================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        identity = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        ip_address = request.remote_addr or "unknown"

        if login_is_limited(identity, ip_address):
            flash("Too many login attempts. Please try again later.", "danger")
            return redirect(url_for("login"))

        with get_db() as db:

            user = db.execute("""
                SELECT * FROM users
                WHERE email = ? OR username = ?
            """, (identity, identity)).fetchone()

        if user and check_password_hash(user["password_hash"], password):

            clear_login_attempts(identity, ip_address)

            session.clear()
            session["user_id"] = user["id"]
            session.permanent = True

            flash("Welcome back to ANIME WORLD!", "success")
            return redirect(url_for("home"))

        record_login_failure(identity, ip_address)

        flash("Incorrect username/email or password.", "danger")
        return redirect(url_for("login"))

    return render_template("auth.html", mode="login")


# ==================================================
# LOGOUT
# ==================================================

@app.route("/logout")
def logout():

    session.clear()

    flash("You have been logged out.", "success")

    return redirect(url_for("home"))


# ==================================================
# HOME PAGE
# ==================================================

@app.route("/")
def home():

    with get_db() as db:

        total_members = db.execute("""
            SELECT COUNT(*) AS total FROM users
        """).fetchone()["total"]

        recent_members = db.execute("""
            SELECT username, avatar
            FROM users
            ORDER BY id DESC
            LIMIT 6
        """).fetchall()

        recent_reviews = db.execute("""
            SELECT reviews.*, users.username
            FROM reviews
            JOIN users ON users.id = reviews.user_id
            ORDER BY reviews.id DESC
            LIMIT 5
        """).fetchall()

    return render_template(
        "home.html",
        total_members=total_members,
        recent_members=recent_members,
        recent_reviews=recent_reviews
    )


# ==================================================
# PROFILE
# ==================================================

@app.route("/profile")
@login_required
def profile():

    with get_db() as db:

        user = db.execute("""
            SELECT id, username, email, avatar, created_at
            FROM users
            WHERE id = ?
        """, (session["user_id"],)).fetchone()

        user_reviews = db.execute("""
            SELECT *
            FROM reviews
            WHERE user_id = ?
            ORDER BY id DESC
        """, (session["user_id"],)).fetchall()

    return render_template(
        "profile.html",
        user=user,
        reviews=user_reviews
    )


# ==================================================
# UPDATE PROFILE
# ==================================================

@app.route("/profile/update", methods=["POST"])
@login_required
def update_profile():

    username = request.form.get("username", "").strip()

    if len(username) < 3 or len(username) > 25:
        flash("Username must be between 3 and 25 characters.", "danger")
        return redirect(url_for("profile"))

    if not username.replace("_", "").isalnum():
        flash("Invalid username.", "danger")
        return redirect(url_for("profile"))

    with get_db() as db:

        existing = db.execute("""
            SELECT id FROM users
            WHERE username = ? AND id != ?
        """, (username, session["user_id"])).fetchone()

        if existing:
            flash("That username is already taken.", "danger")
            return redirect(url_for("profile"))

        db.execute("""
            UPDATE users
            SET username = ?
            WHERE id = ?
        """, (username, session["user_id"]))

        avatar = request.files.get("avatar")

        if avatar and avatar.filename:

            filename, error = save_avatar(avatar)

            if error:
                flash(error, "danger")
                return redirect(url_for("profile"))

            db.execute("""
                UPDATE users
                SET avatar = ?
                WHERE id = ?
            """, (filename, session["user_id"]))

        db.commit()

    flash("Profile updated successfully!", "success")
    return redirect(url_for("profile"))


# ==================================================
# MEMBERS
# ==================================================

@app.route("/members")
def members():

    with get_db() as db:

        all_members = db.execute("""
            SELECT id, username, avatar, created_at
            FROM users
            ORDER BY username ASC
        """).fetchall()

    return render_template(
        "member.html",
        members=all_members
    )


# ==================================================
# MEMBER PROFILE
# ==================================================

@app.route("/member/<int:user_id>")
def member(user_id):

    with get_db() as db:

        member_user = db.execute("""
            SELECT id, username, avatar, created_at
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if not member_user:
            flash("Member not found.", "warning")
            return redirect(url_for("members"))

        member_reviews = db.execute("""
            SELECT *
            FROM reviews
            WHERE user_id = ?
            ORDER BY id DESC
        """, (user_id,)).fetchall()

    return render_template(
        "member.html",
        member=member_user,
        reviews=member_reviews
    )


# ==================================================
# GAMES PAGE
# ==================================================

@app.route("/games")
def games():

    return render_template("games.html")


# ==================================================
# ANIME REVIEWS
# ==================================================

@app.route("/ratings")
def ratings():

    with get_db() as db:

        all_reviews = db.execute("""
            SELECT
                reviews.*,
                users.username,
                users.avatar
            FROM reviews
            JOIN users ON users.id = reviews.user_id
            ORDER BY reviews.id DESC
        """).fetchall()

    return render_template(
        "ratings.html",
        reviews=all_reviews
    )


# ==================================================
# SUBMIT REVIEW
# ==================================================

@app.route("/ratings/add", methods=["POST"])
@login_required
def add_review():

    anime_title = request.form.get("anime_title", "").strip()
    review_text = request.form.get("review", "").strip()

    try:
        rating = int(request.form.get("rating", 0))
    except ValueError:
        rating = 0

    if not anime_title or len(anime_title) > 100:
        flash("Enter a valid anime title.", "danger")
        return redirect(url_for("ratings"))

    if not review_text or len(review_text) > 1000:
        flash("Your review must be between 1 and 1000 characters.", "danger")
        return redirect(url_for("ratings"))

    if rating < 1 or rating > 5:
        flash("Choose a rating from 1 to 5.", "danger")
        return redirect(url_for("ratings"))

    with get_db() as db:

        db.execute("""
            INSERT INTO reviews
            (user_id, anime_title, rating, review, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            session["user_id"],
            anime_title,
            rating,
            review_text,
            current_time()
        ))

        db.commit()

    flash("Your review has been published!", "success")
    return redirect(url_for("ratings"))


# ==================================================
# DELETE YOUR OWN REVIEW
# ==================================================

@app.route("/ratings/delete/<int:review_id>", methods=["POST"])
@login_required
def delete_review(review_id):

    with get_db() as db:

        db.execute("""
            DELETE FROM reviews
            WHERE id = ? AND user_id = ?
        """, (
            review_id,
            session["user_id"]
        ))

        db.commit()

    flash("Review deleted if it belonged to your account.", "success")
    return redirect(url_for("ratings"))


# ==================================================
# LIVE CHAT
# ==================================================

active_chat_users = {}


@app.route("/chat")
@login_required
def chat():

    return render_template(
        "chat.html",
        username=session.get("username", "")
    )


@socketio.on("join")
def handle_join(data):

    user_id = session.get("user_id")

    if not user_id:
        return

    with get_db() as db:

        user = db.execute("""
            SELECT username
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    if not user:
        return

    username = user["username"]

    join_room("anime_lounge")

    active_chat_users[user_id] = {
        "username": username,
        "last_seen": time.time()
    }

    emit(
        "system_message",
        {"message": username + " joined the Anime Lounge."},
        to="anime_lounge"
    )

    emit(
        "online_users",
        [
            item["username"]
            for item in active_chat_users.values()
        ],
        to="anime_lounge"
    )


@socketio.on("send_message")
def handle_message(data):

    user_id = session.get("user_id")

    if not user_id:
        return

    message = str(data.get("message", "")).strip()

    if not message or len(message) > 500:
        return

    with get_db() as db:

        user = db.execute("""
            SELECT username
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    if not user:
        return

    emit(
        "new_message",
        {
            "username": user["username"],
            "message": message,
            "time": datetime.now().strftime("%H:%M")
        },
        to="anime_lounge"
    )


@socketio.on("disconnect")
def handle_disconnect():

    user_id = session.get("user_id")

    if user_id and user_id in active_chat_users:

        username = active_chat_users[user_id]["username"]

        active_chat_users.pop(user_id, None)

        emit(
            "system_message",
            {"message": username + " left the Anime Lounge."},
            to="anime_lounge"
        )

        emit(
            "online_users",
            [
                item["username"]
                for item in active_chat_users.values()
            ],
            to="anime_lounge"
        )
        # ==================================================
# ADMIN CONFIGURATION
# ==================================================

ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()


def is_admin_user():

    user_id = session.get("user_id")

    if not user_id or not ADMIN_EMAIL:
        return False

    with get_db() as db:

        user = db.execute("""
            SELECT email
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    return bool(
        user and user["email"].lower() == ADMIN_EMAIL
    )


def admin_required(view):

    @wraps(view)
    def wrapped(*args, **kwargs):

        if not is_admin_user():
            flash("You do not have permission to access that page.", "danger")
            return redirect(url_for("home"))

        return view(*args, **kwargs)

    return wrapped


# ==================================================
# ANIME DATABASE TABLES
# ==================================================

def init_watch_tables():

    with get_db() as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS anime_catalogue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                slug TEXT UNIQUE NOT NULL,
                description TEXT NOT NULL,
                genre TEXT DEFAULT '',
                poster TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS anime_episodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                anime_id INTEGER NOT NULL,
                episode_number INTEGER NOT NULL,
                title TEXT NOT NULL,
                video_url TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(anime_id)
                    REFERENCES anime_catalogue(id),
                UNIQUE(anime_id, episode_number)
            )
        """)

        db.commit()

        starter_anime = [
            (
                "Jujutsu Kaisen",
                "jujutsu-kaisen",
                "A young student becomes involved in a dangerous world of curses and supernatural battles.",
                "Action, Supernatural"
            ),
            (
                "My Hero Academia",
                "my-hero-academia",
                "In a world where most people have special abilities, a young boy works towards becoming a hero.",
                "Action, Superhero"
            ),
            (
                "Naruto",
                "naruto",
                "A young ninja dreams of becoming the strongest leader in his village.",
                "Adventure, Action"
            ),
            (
                "One Piece",
                "one-piece",
                "A determined young pirate travels across the seas searching for a legendary treasure.",
                "Adventure, Fantasy"
            ),
            (
                "Demon Slayer",
                "demon-slayer",
                "A young swordsman sets out on a journey to protect his family and help his sister.",
                "Action, Fantasy"
            ),
            (
                "Dragon Ball Z",
                "dragon-ball-z",
                "Powerful fighters defend Earth against extraordinary threats.",
                "Action, Adventure"
            ),
            (
                "Chainsaw Man",
                "chainsaw-man",
                "A young devil hunter gets caught up in a strange supernatural world.",
                "Action, Supernatural"
            ),
            (
                "Haikyuu!!",
                "haikyuu",
                "A passionate volleyball player works hard to reach the top of the sport.",
                "Sports, Comedy"
            ),
            (
                "Death Note",
                "death-note",
                "A mysterious notebook changes the life of a student and leads to a battle of intelligence.",
                "Mystery, Thriller"
            ),
            (
                "Spy x Family",
                "spy-x-family",
                "An unusual family tries to keep its secrets while living an ordinary-looking life.",
                "Comedy, Action"
            )
        ]

        for title, slug, description, genre in starter_anime:

            db.execute("""
                INSERT OR IGNORE INTO anime_catalogue
                (title, slug, description, genre, poster, created_at)
                VALUES (?, ?, ?, ?, '', ?)
            """, (
                title,
                slug,
                description,
                genre,
                current_time()
            ))

        db.commit()


init_watch_tables()


# ==================================================
# VIDEO LINK VALIDATION
# ==================================================

from urllib.parse import urlparse, parse_qs


def safe_video_url(url):

    if not url:
        return None

    url = url.strip()

    if len(url) > 1000:
        return None

    parsed = urlparse(url)

    if parsed.scheme != "https":
        return None

    host = (parsed.hostname or "").lower()

    allowed_video_hosts = {
        "youtube.com",
        "www.youtube.com",
        "youtu.be",
        "www.youtube-nocookie.com"
    }

    if host in allowed_video_hosts:

        video_id = ""

        if host in ("youtube.com", "www.youtube.com"):
            video_id = parse_qs(parsed.query).get("v", [""])[0]

        elif host == "youtu.be":
            video_id = parsed.path.strip("/")

        else:
            video_id = parsed.path.split("/embed/")[-1].split("/")[0]

        if not video_id or not video_id.replace("-", "").replace("_", "").isalnum():
            return None

        return (
            "https://www.youtube-nocookie.com/embed/"
            + video_id
        )

    allowed_file_extensions = (
        ".mp4",
        ".webm",
        ".ogg"
    )

    if not any(parsed.path.lower().endswith(ext)
               for ext in allowed_file_extensions):
        return None

    return url


# ==================================================
# ANIME WATCH CATALOGUE
# ==================================================

@app.route("/watch")
def watch():

    with get_db() as db:

        anime_list = db.execute("""
            SELECT
                anime_catalogue.*,
                COUNT(anime_episodes.id) AS episode_count
            FROM anime_catalogue
            LEFT JOIN anime_episodes
                ON anime_catalogue.id = anime_episodes.anime_id
            GROUP BY anime_catalogue.id
            ORDER BY anime_catalogue.title ASC
        """).fetchall()

    return render_template(
        "watch.html",
        anime_list=anime_list
    )


# ==================================================
# ANIME DETAILS
# ==================================================

@app.route("/watch/<slug>")
def anime_detail(slug):

    with get_db() as db:

        anime = db.execute("""
            SELECT *
            FROM anime_catalogue
            WHERE slug = ?
        """, (slug,)).fetchone()

        if not anime:
            flash("Anime not found.", "warning")
            return redirect(url_for("watch"))

        episodes = db.execute("""
            SELECT *
            FROM anime_episodes
            WHERE anime_id = ?
            ORDER BY episode_number ASC
        """, (anime["id"],)).fetchall()

    return render_template(
        "anime_detail.html",
        anime=anime,
        episodes=episodes,
        selected_episode=None
    )


# ==================================================
# WATCH AN EPISODE
# ==================================================

@app.route("/watch/<slug>/episode/<int:episode_id>")
def watch_episode(slug, episode_id):

    with get_db() as db:

        anime = db.execute("""
            SELECT *
            FROM anime_catalogue
            WHERE slug = ?
        """, (slug,)).fetchone()

        if not anime:
            flash("Anime not found.", "warning")
            return redirect(url_for("watch"))

        episode = db.execute("""
            SELECT *
            FROM anime_episodes
            WHERE id = ? AND anime_id = ?
        """, (
            episode_id,
            anime["id"]
        )).fetchone()

        if not episode:
            flash("Episode not found.", "warning")
            return redirect(
                url_for("anime_detail", slug=slug)
            )

        episodes = db.execute("""
            SELECT *
            FROM anime_episodes
            WHERE anime_id = ?
            ORDER BY episode_number ASC
        """, (anime["id"],)).fetchall()

    return render_template(
        "anime_detail.html",
        anime=anime,
        episodes=episodes,
        selected_episode=episode
    )


# ==================================================
# ADMIN PANEL
# ==================================================

@app.route("/admin")
@login_required
@admin_required
def admin():

    with get_db() as db:

        users = db.execute("""
            SELECT
                id,
                username,
                email,
                avatar,
                created_at
            FROM users
            ORDER BY id DESC
        """).fetchall()

        anime_list = db.execute("""
            SELECT
                anime_catalogue.*,
                COUNT(anime_episodes.id) AS episode_count
            FROM anime_catalogue
            LEFT JOIN anime_episodes
                ON anime_catalogue.id = anime_episodes.anime_id
            GROUP BY anime_catalogue.id
            ORDER BY anime_catalogue.title
        """).fetchall()

        total_members = db.execute("""
            SELECT COUNT(*) AS total FROM users
        """).fetchone()["total"]

        total_anime = db.execute("""
            SELECT COUNT(*) AS total FROM anime_catalogue
        """).fetchone()["total"]

        total_episodes = db.execute("""
            SELECT COUNT(*) AS total FROM anime_episodes
        """).fetchone()["total"]

    online_users = [
        item["username"]
        for item in active_chat_users.values()
    ]

    return render_template(
        "admin.html",
        users=users,
        anime_list=anime_list,
        total_members=total_members,
        total_anime=total_anime,
        total_episodes=total_episodes,
        online_users=online_users
    )


# ==================================================
# ADD ANIME
# ==================================================

@app.route("/admin/anime/add", methods=["POST"])
@login_required
@admin_required
def add_anime():

    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    genre = request.form.get("genre", "").strip()
    poster = request.form.get("poster", "").strip()

    if not title or not description:
        flash("Anime title and description are required.", "danger")
        return redirect(url_for("admin"))

    if len(title) > 100 or len(description) > 1500:
        flash("The anime information is too long.", "danger")
        return redirect(url_for("admin"))

    slug = "-".join(
        title.lower().split()
    )

    slug = "".join(
        character
        for character in slug
        if character.isalnum() or character == "-"
    )

    if not slug:
        flash("Invalid anime title.", "danger")
        return redirect(url_for("admin"))

    if poster and (
        not poster.startswith("https://")
        or len(poster) > 1000
    ):
        flash("Poster must be a valid HTTPS image URL.", "danger")
        return redirect(url_for("admin"))

    try:

        with get_db() as db:

            db.execute("""
                INSERT INTO anime_catalogue
                (title, slug, description, genre, poster, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                title,
                slug,
                description,
                genre[:150],
                poster,
                current_time()
            ))

            db.commit()

        flash("Anime added successfully!", "success")

    except sqlite3.IntegrityError:
        flash("That anime already exists.", "danger")

    return redirect(url_for("admin"))


# ==================================================
# ADD EPISODE
# ==================================================

@app.route("/admin/episode/add", methods=["POST"])
@login_required
@admin_required
def add_episode():

    try:
        anime_id = int(request.form.get("anime_id", 0))
        episode_number = int(request.form.get("episode_number", 0))
    except ValueError:
        flash("Invalid anime or episode number.", "danger")
        return redirect(url_for("admin"))

    title = request.form.get("title", "").strip()
    video_url = request.form.get("video_url", "").strip()

    safe_url = safe_video_url(video_url)

    if not safe_url:
        flash("Use a supported YouTube link or direct HTTPS video link.", "danger")
        return redirect(url_for("admin"))

    if not title or len(title) > 120:
        flash("Enter a valid episode title.", "danger")
        return redirect(url_for("admin"))

    if episode_number < 1 or episode_number > 10000:
        flash("Invalid episode number.", "danger")
        return redirect(url_for("admin"))

    with get_db() as db:

        anime = db.execute("""
            SELECT id FROM anime_catalogue
            WHERE id = ?
        """, (anime_id,)).fetchone()

        if not anime:
            flash("Anime not found.", "danger")
            return redirect(url_for("admin"))

        try:

            db.execute("""
                INSERT INTO anime_episodes
                (anime_id, episode_number, title, video_url, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (
                anime_id,
                episode_number,
                title,
                safe_url,
                current_time()
            ))

            db.commit()

            flash("Episode added successfully!", "success")

        except sqlite3.IntegrityError:
            flash("That episode number already exists.", "danger")

    return redirect(url_for("admin"))


# ==================================================
# DELETE EPISODE
# ==================================================

@app.route("/admin/episode/delete/<int:episode_id>", methods=["POST"])
@login_required
@admin_required
def delete_episode(episode_id):

    with get_db() as db:

        db.execute("""
            DELETE FROM anime_episodes
            WHERE id = ?
        """, (episode_id,))

        db.commit()

    flash("Episode deleted.", "success")
    return redirect(url_for("admin"))


# ==================================================
# DELETE ANIME
# ==================================================

@app.route("/admin/anime/delete/<int:anime_id>", methods=["POST"])
@login_required
@admin_required
def delete_anime(anime_id):

    with get_db() as db:

        db.execute("""
            DELETE FROM anime_episodes
            WHERE anime_id = ?
        """, (anime_id,))

        db.execute("""
            DELETE FROM anime_catalogue
            WHERE id = ?
        """, (anime_id,))

        db.commit()

    flash("Anime and its episodes deleted.", "success")
    return redirect(url_for("admin"))
# ==================================================
# ERROR HANDLERS
# ==================================================

@app.errorhandler(404)
def page_not_found(error):

    return render_template(
        "base.html"
    ), 404


@app.errorhandler(413)
def file_too_large(error):

    flash("The uploaded file is too large.", "danger")

    return redirect(
        request.referrer or url_for("home")
    )


@app.errorhandler(500)
def internal_server_error(error):

    app.logger.exception("Internal server error")

    return "Something went wrong. Please try again later.", 500


# ==================================================
# SECURITY HEADERS
# ==================================================

@app.after_request
def security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=()"

    return response


# ==================================================
# HEALTH CHECK
# ==================================================

@app.route("/health")
def health():

    return jsonify({
        "status": "online",
        "website": "ANIME WORLD"
    })


# ==================================================
# START SERVER
# ==================================================

if __name__ == "__main__":

    socketio.run(
        app,
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )