"""Scholarship Finder India - Flask application."""

import os
import csv
import sqlite3
import secrets
import re
from datetime import timedelta
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, g, abort
)
from werkzeug.security import generate_password_hash, check_password_hash


# ---------------------------------------------------------------------
# APP CONFIGURATION
# ---------------------------------------------------------------------

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)

# Set SECRET_KEY in Render -> Environment. A stable local fallback is used
# only for local development; never rely on it for a deployed website.
secret_key = os.environ.get("SECRET_KEY")
if not secret_key:
    if os.environ.get("RENDER") == "true":
        raise RuntimeError(
            "SECRET_KEY is missing. Add a strong SECRET_KEY in Render Environment."
        )
    secret_key = "local-development-only-change-this-secret-key"

app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(os.environ.get("RENDER") == "true"),
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

# For Render Persistent Disk, set DATABASE_PATH=/var/data/scholarship.db
# The fallback path is suitable for local development only.
DB = os.environ.get("DATABASE_PATH", os.path.join(BASE, "scholarship.db"))
CSV_FILE = os.environ.get(
    "SCHOLARSHIP_CSV",
    os.path.join(BASE, "data", "sample_schemes.csv")
)


# ---------------------------------------------------------------------
# CONSTANTS
# ---------------------------------------------------------------------

STATES = [
    "Andhra Pradesh", "Arunachal Pradesh", "Assam", "Bihar",
    "Chhattisgarh", "Goa", "Gujarat", "Haryana", "Himachal Pradesh",
    "Jharkhand", "Karnataka", "Kerala", "Madhya Pradesh",
    "Maharashtra", "Manipur", "Meghalaya", "Mizoram", "Nagaland",
    "Odisha", "Punjab", "Rajasthan", "Sikkim", "Tamil Nadu",
    "Telangana", "Tripura", "Uttar Pradesh", "Uttarakhand",
    "West Bengal"
]

UTS = [
    "Andaman and Nicobar Islands", "Chandigarh",
    "Dadra and Nagar Haveli and Daman and Diu",
    "Delhi", "Jammu and Kashmir", "Ladakh",
    "Lakshadweep", "Puducherry"
]


# ---------------------------------------------------------------------
# DATABASE
# ---------------------------------------------------------------------

def db():
    if "db" not in g:
        # Ensure the parent folder exists (for example /var/data on Render).
        db_folder = os.path.dirname(os.path.abspath(DB))
        os.makedirs(db_folder, exist_ok=True)
        g.db = sqlite3.connect(DB, timeout=30)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
        g.db.execute("PRAGMA busy_timeout=30000")
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def number(value, default=None):
    try:
        if value is None or str(value).strip() == "":
            return default
        return int(float(str(value).replace(",", "").strip()))
    except (ValueError, TypeError):
        return default


def init_db():
    db_folder = os.path.dirname(os.path.abspath(DB))
    os.makedirs(db_folder, exist_ok=True)
    connection = sqlite3.connect(DB, timeout=30)
    connection.execute("PRAGMA foreign_keys=ON")

    try:
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'student'
            );

            CREATE TABLE IF NOT EXISTS profiles (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                full_name TEXT,
                age INTEGER,
                state TEXT,
                medium TEXT,
                community TEXT,
                disability TEXT,
                income INTEGER,
                gender TEXT,
                course TEXT,
                level TEXT
            );

            CREATE TABLE IF NOT EXISTS schemes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE,
                category TEXT,
                state TEXT,
                department TEXT,
                description TEXT,
                min_age INTEGER,
                max_age INTEGER,
                max_income INTEGER,
                community TEXT,
                gender TEXT,
                medium TEXT,
                disability TEXT,
                course TEXT,
                level TEXT,
                docs TEXT,
                website TEXT,
                verified INTEGER DEFAULT 0,
                active INTEGER DEFAULT 1
            );
        """)

        count = connection.execute(
            "SELECT COUNT(*) FROM schemes"
        ).fetchone()[0]

        if count == 0:
            if not os.path.exists(CSV_FILE):
                app.logger.warning(
                    "Scholarship CSV not found at %s. User accounts can still work; "
                    "scholarship schemes will remain empty until the CSV is added.",
                    CSV_FILE
                )
            else:
                with open(CSV_FILE, "r", encoding="utf-8-sig", newline="") as file:
                    reader = csv.DictReader(file)
                    if not reader.fieldnames:
                        raise ValueError("Scholarship CSV has no column headers.")

                    required = {
                        "name", "category", "state", "department",
                        "description", "min_age", "max_age", "max_income",
                        "community", "gender", "medium", "disability",
                        "course", "level", "docs", "website"
                    }
                    missing = required - set(reader.fieldnames)
                    if missing:
                        raise ValueError(
                            "CSV missing columns: " + ", ".join(sorted(missing))
                        )

                    inserted = 0
                    for row in reader:
                        if not (row.get("name") or "").strip():
                            continue
                        values = {
                            key: (row.get(key) or "").strip()
                            for key in reader.fieldnames
                        }
                        try:
                            connection.execute("""
                                INSERT OR IGNORE INTO schemes (
                                    name, category, state, department,
                                    description, min_age, max_age, max_income,
                                    community, gender, medium, disability,
                                    course, level, docs, website, verified, active
                                ) VALUES (
                                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                                    ?, ?, ?, ?, ?, ?
                                )
                            """, (
                                values["name"],
                                values["category"] or "State",
                                values["state"] or "Any",
                                values["department"],
                                values["description"],
                                number(values["min_age"]),
                                number(values["max_age"]),
                                number(values["max_income"], 0),
                                values["community"] or "Any",
                                values["gender"] or "Any",
                                values["medium"] or "Any",
                                values["disability"] or "Any",
                                values["course"] or "Any",
                                values["level"] or "Any",
                                values["docs"],
                                values["website"],
                                number(values.get("verified"), 0),
                                number(values.get("active"), 1)
                            ))
                            inserted += 1
                        except sqlite3.Error:
                            app.logger.exception(
                                "Could not import scheme: %s", values["name"]
                            )
                    app.logger.info("Imported %s scholarship rows.", inserted)

        connection.commit()
    finally:
        connection.close()


# ---------------------------------------------------------------------
# SECURITY / TEMPLATE CONTEXT
# ---------------------------------------------------------------------

@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not token or not expected or not secrets.compare_digest(token, expected):
            abort(400, "Invalid form token. Please reload the page and try again.")


@app.context_processor
def inject():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(32)
    return {
        "csrf": session["_csrf"],
        "user_name": session.get("name"),
        "STATES": STATES,
        "UTS": UTS,
    }


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "uid" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------
# SCHOLARSHIP ELIGIBILITY
# ---------------------------------------------------------------------

def ok(rule, value):
    options = [item.strip().lower() for item in str(rule or "Any").split("|")]
    actual = str(value or "").strip().lower()
    return "any" in options or actual in options


def check(scheme, profile):
    reasons = []
    matched = True

    def step(passed, yes, no):
        nonlocal matched
        reasons.append(("✓ " if passed else "✗ ") + (yes if passed else no))
        matched = matched and passed

    category = str(scheme["category"] or "").strip()
    if category.lower() != "central":
        student_state = str(profile["state"] or "").strip().lower()
        scheme_state = str(scheme["state"] or "").strip().lower()
        step(
            scheme_state in ("any", student_state),
            f"Open to {profile['state']} residents",
            f"Only for {scheme['state']}"
        )

    age = number(profile["age"])
    income = number(profile["income"])
    minimum_age = number(scheme["min_age"])
    maximum_age = number(scheme["max_age"])
    maximum_income = number(scheme["max_income"])

    if minimum_age is not None or maximum_age is not None:
        passed = (
            age is not None
            and (minimum_age is None or age >= minimum_age)
            and (maximum_age is None or age <= maximum_age)
        )
        step(passed, "Age within range", "Age outside range")

    if maximum_income is not None and maximum_income > 0:
        passed = income is not None and income <= maximum_income
        step(
            passed,
            f"Income within ₹{maximum_income:,}",
            f"Income above ₹{maximum_income:,}"
        )

    fields = [
        ("community", "Community"),
        ("gender", "Gender"),
        ("medium", "Medium"),
        ("disability", "Disability status"),
        ("course", "Course"),
        ("level", "Education level"),
    ]

    for key, label in fields:
        rule = scheme[key] or "Any"
        value = profile[key] or ""
        if str(rule).strip().lower() != "any":
            step(
                ok(rule, value),
                f"{label} matches",
                f"{label} must be {str(rule).replace('|', ' / ')}"
            )

    return matched, reasons


def profile_of(user_id):
    return db().execute(
        "SELECT * FROM profiles WHERE user_id=?", (user_id,)
    ).fetchone()


# ---------------------------------------------------------------------
# ROUTES
# ---------------------------------------------------------------------

@app.route("/")
def index():
    schemes = db().execute("""
        SELECT name, category
        FROM schemes
        WHERE active=1
        ORDER BY name
    """).fetchall()
    return render_template("index.html", pop=schemes)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        error = None

        if len(name) < 2:
            error = "Enter your full name."
        elif not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            error = "Enter a valid email address."
        elif len(password) < 8:
            error = "Password needs at least 8 characters."
        elif password != confirm:
            error = "Passwords do not match."
        elif db().execute(
            "SELECT 1 FROM users WHERE email=?", (email,)
        ).fetchone():
            error = "Email already registered. Please log in."

        if error:
            flash(error, "danger")
        else:
            try:
                db().execute("""
                    INSERT INTO users(name, email, password_hash)
                    VALUES (?, ?, ?)
                """, (name, email, generate_password_hash(password)))
                db().commit()
                flash("Account created successfully. Please log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                db().rollback()
                flash("This email is already registered. Please log in.", "danger")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = db().execute(
            "SELECT * FROM users WHERE email=?", (email,)
        ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session.permanent = True
            session["uid"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]
            # A fresh CSRF token is created for the new authenticated session.
            session["_csrf"] = secrets.token_hex(32)
            return redirect(url_for("profile"))

        flash("Email or password is incorrect.", "danger")

    return render_template("login.html")


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    profile_data = profile_of(session["uid"])

    if request.method == "POST":
        form = request.form
        age = number(form.get("age"), -1)
        income = number(form.get("income"), -1)
        state = form.get("state", "")

        if not 5 <= age <= 60:
            flash("Enter an age between 5 and 60.", "danger")
        elif income < 0:
            flash("Enter annual family income in rupees.", "danger")
        elif state not in STATES + UTS:
            flash("Choose your State or Union Territory.", "danger")
        else:
            values = (
                session["uid"],
                form.get("full_name", "").strip(),
                age,
                state,
                form.get("medium", ""),
                form.get("community", ""),
                form.get("disability", ""),
                income,
                form.get("gender", ""),
                form.get("course", "").strip(),
                form.get("level", ""),
            )

            db().execute("""
                INSERT INTO profiles (
                    user_id, full_name, age, state, medium, community,
                    disability, income, gender, course, level
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    full_name=excluded.full_name,
                    age=excluded.age,
                    state=excluded.state,
                    medium=excluded.medium,
                    community=excluded.community,
                    disability=excluded.disability,
                    income=excluded.income,
                    gender=excluded.gender,
                    course=excluded.course,
                    level=excluded.level
            """, values)
            db().commit()
            flash("Your profile has been saved.", "success")

            if "find" in form:
                return redirect(url_for("results"))
            return redirect(url_for("profile"))

    # Refresh saved profile after a successful save / page load.
    profile_data = profile_of(session["uid"])
    return render_template("profile.html", p=profile_data)


@app.route("/results")
@login_required
def results():
    profile_data = profile_of(session["uid"])
    if not profile_data:
        flash("Complete your profile to see matching scholarships.", "warning")
        return redirect(url_for("profile"))

    rows = db().execute("""
        SELECT * FROM schemes
        WHERE active=1
        ORDER BY name
    """).fetchall()

    output = {"State/UT": [], "Central": []}
    for scheme in rows:
        try:
            matched, reasons = check(scheme, profile_data)
            if matched:
                key = (
                    "Central"
                    if str(scheme["category"]).strip().lower() == "central"
                    else "State/UT"
                )
                output[key].append((scheme, reasons))
        except Exception:
            app.logger.exception(
                "Eligibility check failed for scheme ID %s", scheme["id"]
            )

    kind = "UT" if profile_data["state"] in UTS else "State"
    total = sum(len(items) for items in output.values())
    return render_template(
        "results.html", p=profile_data, out=output, kind=kind, total=total
    )


@app.route("/scheme/<int:sid>")
def details(sid):
    scheme = db().execute(
        "SELECT * FROM schemes WHERE id=? AND active=1", (sid,)
    ).fetchone()
    if not scheme:
        abort(404)
    return render_template("details.html", s=scheme)


# ---------------------------------------------------------------------
# ERROR HANDLERS
# ---------------------------------------------------------------------

@app.errorhandler(400)
def bad_request(error):
    return (
        "<h2>Request could not be processed</h2>"
        "<p>Please reload the page and try again.</p>",
        400
    )


@app.errorhandler(404)
def not_found(error):
    return "<h2>Page not found</h2><p>The requested page does not exist.</p>", 404


@app.errorhandler(500)
def internal_error(error):
    app.logger.exception("Internal server error: %s", error)
    return "Something went wrong. Please try again later.", 500


# ---------------------------------------------------------------------
# STARTUP
# ---------------------------------------------------------------------

with app.app_context():
    init_db()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
