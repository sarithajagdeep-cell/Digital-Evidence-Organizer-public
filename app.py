
import os
import sqlite3
import hashlib
import uuid

from datetime import datetime
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, send_from_directory,
    abort
)

from werkzeug.security import (
    generate_password_hash, check_password_hash
)

from werkzeug.utils import secure_filename


# =====================================
# FLASK CONFIGURATION
# =====================================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "digital-evidence-organizer-secret-key"
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
DATABASE = os.path.join(BASE_DIR, "evidence.db")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024


# =====================================
# DATABASE CONNECTION
# =====================================

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


# =====================================
# DATABASE INITIALIZATION
# =====================================

def init_db():

    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_id TEXT UNIQUE NOT NULL,
            filename TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            description TEXT,
            file_size INTEGER,
            file_hash TEXT NOT NULL,
            upload_date TEXT NOT NULL,
            uploaded_by TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            evidence_id TEXT,
            event_time TEXT NOT NULL
        )
    """)
    columns = [
        row["name"]
        for row in conn.execute(
            "PRAGMA table_info(evidence)"
        ).fetchall()
    ]

    if "category" not in columns:
        conn.execute("""
            ALTER TABLE evidence
            ADD COLUMN category TEXT DEFAULT 'Other'
        """)


# =====================================
# SHA-256 HASH GENERATION
# =====================================

def calculate_hash(filepath):

    sha256 = hashlib.sha256()

    with open(filepath, "rb") as file:

        for chunk in iter(
            lambda: file.read(4096), b""
        ):

            sha256.update(chunk)

    return sha256.hexdigest()


# =====================================
# ACTIVITY LOGGING
# =====================================

def log_activity(action, evidence_id=None):

    conn = get_db()

    conn.execute("""
        INSERT INTO audit_log (
            username,
            action,
            evidence_id,
            event_time
        )
        VALUES (?, ?, ?, ?)
    """, (
        session.get("username"),
        action,
        evidence_id,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()


# =====================================
# LOGIN REQUIRED DECORATOR
# =====================================

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "username" not in session:
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# =====================================
# LOGIN PAGE
# =====================================

@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():

    if "username" in session:
        return redirect(url_for("index"))

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        conn = get_db()

        user = conn.execute("""
            SELECT * FROM users
            WHERE username = ?
        """, (username,)).fetchone()

        conn.close()

        if user and check_password_hash(
            user["password"], password
        ):

            session.clear()
            session["username"] = username

            return redirect(url_for("index"))

        flash("Invalid username or password!")

    return render_template("login.html")

# =====================================
# USER REGISTRATION
# =====================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if "username" in session:
        return redirect(url_for("index"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Please enter username and password!")
            return render_template("register.html")

        if len(password) < 8:
            flash("Password must contain at least 8 characters!")
            return render_template("register.html")

        conn = get_db()

        try:
            conn.execute("""
                INSERT INTO users (username, password)
                VALUES (?, ?)
            """, (
                username,
                generate_password_hash(password)
            ))

            conn.commit()
            flash("Account created successfully! Please login.")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("Username already exists! Choose another.")

        finally:
            conn.close()

    return render_template("register.html")



# =====================================
# DASHBOARD
# =====================================

@app.route("/dashboard")
@login_required
def index():

    conn = get_db()

    evidence = conn.execute("""
        SELECT * FROM evidence
        ORDER BY id DESC
    """).fetchall()

    total = conn.execute("""
        SELECT COUNT(*) FROM evidence
    """).fetchone()[0]

    logs = conn.execute("""
        SELECT * FROM audit_log
        ORDER BY id DESC
        LIMIT 10
    """).fetchall()

    conn.close()

    return render_template(
        "index.html",
        evidence=evidence,
        total=total,
        logs=logs
    )


# =====================================
# UPLOAD EVIDENCE
# =====================================



@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():

    if request.method == "POST":

        file = request.files.get("file")

        description = request.form.get(
            "description", ""
        ).strip()

        if not file or not file.filename:
            flash("Please select a file!")
            return redirect(url_for("upload"))

        original_name = secure_filename(file.filename)

        if not original_name:
            flash("Invalid filename!")
            return redirect(url_for("upload"))

        # Automatically detect category
        extension = os.path.splitext(original_name)[1].lower()

        if extension in [
            ".pdf", ".doc", ".docx", ".txt",
            ".xls", ".xlsx", ".ppt", ".pptx"
        ]:
            category = "Documents"

        elif extension in [
            ".jpg", ".jpeg", ".png", ".gif",
            ".bmp", ".webp"
        ]:
            category = "Images"

        elif extension in [
            ".mp4", ".avi", ".mov", ".mkv", ".wmv"
        ]:
            category = "Videos"

        elif extension in [
            ".mp3", ".wav", ".aac", ".ogg", ".m4a"
        ]:
            category = "Audio"

        elif extension in [".eml", ".msg"]:
            category = "Emails"

        else:
            category = "Other"

        stored_name = str(uuid.uuid4()) + ".evidence"

        filepath = os.path.join(
            UPLOAD_FOLDER,
            stored_name
        )

        file.save(filepath)

        try:
            file_hash = calculate_hash(filepath)
            file_size = os.path.getsize(filepath)

            evidence_id = (
                "EVD-" + uuid.uuid4().hex[:10].upper()
            )

            upload_date = datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )

            conn = get_db()

            conn.execute("""
                INSERT INTO evidence (
                    evidence_id,
                    filename,
                    stored_name,
                    description,
                    category,
                    file_size,
                    file_hash,
                    upload_date,
                    uploaded_by
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                evidence_id,
                original_name,
                stored_name,
                description,
                category,
                file_size,
                file_hash,
                upload_date,
                session["username"]
            ))

            conn.commit()
            conn.close()

            log_activity(
                "Evidence uploaded",
                evidence_id
            )

            flash("Evidence uploaded successfully!")
            return redirect(url_for("index"))

        except Exception:
            if os.path.exists(filepath):
                os.remove(filepath)
            raise

    return render_template("upload.html")


# =====================================
# DOWNLOAD EVIDENCE
# =====================================

@app.route("/download/<int:evidence_id>")
@login_required
def download(evidence_id):

    conn = get_db()

    record = conn.execute("""
    SELECT * FROM evidence
    WHERE id = ? AND uploaded_by = ?
""", (evidence_id, session["username"])).fetchone()

    conn.close()

    if record is None:
        abort(404)

    filepath = os.path.join(
        UPLOAD_FOLDER,
        record["stored_name"]
    )

    if not os.path.isfile(filepath):
        abort(404)

    # Verify file integrity before download
    current_hash = calculate_hash(filepath)

    if current_hash != record["file_hash"]:

        abort(
            409,
            description="Evidence integrity verification failed."
        )

    log_activity(
        "Evidence downloaded",
        record["evidence_id"]
    )

    return send_from_directory(
        UPLOAD_FOLDER,
        record["stored_name"],
        as_attachment=True,
        download_name=record["filename"]
    )


# =====================================
# LOGOUT
# =====================================

@app.route("/logout")
@login_required
def logout():

    session.clear()

    return redirect(url_for("login"))


# =====================================
# FILE SIZE ERROR
# =====================================

@app.errorhandler(413)
def file_too_large(error):

    flash("File is too large. Maximum size is 50 MB.")

    return redirect(url_for("upload"))


# =====================================
# RUN APPLICATION
# =====================================

# Initialize database when the app starts
init_db()

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
