import os
import csv
import io
import secrets
from functools import wraps

import psycopg
from psycopg.rows import dict_row
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, make_response
)
from werkzeug.security import generate_password_hash, check_password_hash

DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is missing. Add your Neon connection string in Render.")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY")
if not app.secret_key:
    raise RuntimeError("SECRET_KEY is missing. Add a secret value in Render.")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=2 * 1024 * 1024
)

SECTIONS = ["Primary", "Secondary"]
SCORE_LIMITS = {"Primary": (40, 60), "Secondary": (30, 70)}
TERMS = ["First Term", "Second Term", "Third Term"]

SUBJECTS = {
    "Primary": [
        "Mathematics",
        "English Language",
        "Civic Education",
        "Social Studies",
        "Science",
        "Home Economics",
        "Agricultural Science",
        "Quantitative Reasoning",
        "Verbal Reasoning",
        "PHE",
        "Basic Science",
        "Basic Technology",
        "CCA",
        "History",
        "ICT",
        "Yoruba",
        "CRK",
        "Security Education"
    ],

    "JSS": [
        "Mathematics",
        "English Language",
        "Basic Science",
        "Basic Technology",
        "Social Studies",
        "Civic Education",
        "Business Studies",
        "Home Economics",
        "Agricultural Science",
        "Computer Studies (ICT)",
        "Physical and Health Education (PHE)",
        "Cultural and Creative Arts (CCA)",
        "History",
        "Yoruba",
        "Christian Religious Studies (CRS)",
        "Security Education",
        "French",
        "Religious Studies"
    ],

    "SSS": [
        "Mathematics",
        "English Language",
        "Biology",
        "Chemistry",
        "Physics",
        "Agricultural Science",
        "Economics",
        "Geography",
        "Government",
        "Civic Education",
        "Literature in English",
        "CRS",
        "IRS",
        "Computer Studies",
        "Business Studies",
        "Financial Accounting",
        "Commerce",
        "Yoruba",
        "Home Economics",
        "Further Mathematics"
    ]
}


def get_subject_group(class_name):
    name = class_name.strip().upper().replace(" ", "")

    if name.startswith("PRIMARY"):
        return "Primary"
    elif name.startswith("JSS"):
        return "JSS"
    elif name.startswith("SSS"):
        return "SSS"

    return None

def db():
    """Open a Neon PostgreSQL connection with dictionary-style rows."""
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def init_db():
    username = os.environ.get("ADMIN_USERNAME", "admin").strip()
    password = os.environ.get("ADMIN_PASSWORD")
    if not password:
        raise RuntimeError("ADMIN_PASSWORD is missing in Render environment variables.")

    with db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS admins (
                id BIGSERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS students (
                id BIGSERIAL PRIMARY KEY,
                admission_no TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL,
                section TEXT,
                class_name TEXT,
                pin_hash TEXT
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS results (
                id BIGSERIAL PRIMARY KEY,
                student_id BIGINT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
                session_name TEXT NOT NULL,
                term TEXT NOT NULL,
                subject TEXT NOT NULL,
                ca DOUBLE PRECISION NOT NULL DEFAULT 0,
                exam DOUBLE PRECISION NOT NULL DEFAULT 0,
                teacher_remark TEXT DEFAULT '',
                UNIQUE(student_id, session_name, term, subject)
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS comments (
                id BIGSERIAL PRIMARY KEY,
                student_id BIGINT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
                session_name TEXT NOT NULL,
                term TEXT NOT NULL,
                class_teacher TEXT DEFAULT '',
                principal TEXT DEFAULT '',
                UNIQUE(student_id, session_name, term)
            )
        """)

        # Safely add fields if these tables were created by an earlier version.
        con.execute("ALTER TABLE students ADD COLUMN IF NOT EXISTS pin_hash TEXT")
        con.execute("ALTER TABLE students ADD COLUMN IF NOT EXISTS section TEXT")
        con.execute("ALTER TABLE students ADD COLUMN IF NOT EXISTS class_name TEXT")
        con.execute("ALTER TABLE results ADD COLUMN IF NOT EXISTS subject TEXT")
        con.execute("ALTER TABLE results ADD COLUMN IF NOT EXISTS ca DOUBLE PRECISION DEFAULT 0")
        con.execute("ALTER TABLE results ADD COLUMN IF NOT EXISTS exam DOUBLE PRECISION DEFAULT 0")
        con.execute("ALTER TABLE results ADD COLUMN IF NOT EXISTS teacher_remark TEXT DEFAULT ''")
        con.execute("ALTER TABLE comments ADD COLUMN IF NOT EXISTS term TEXT")
        con.execute("ALTER TABLE comments ADD COLUMN IF NOT EXISTS class_teacher TEXT DEFAULT ''")
        con.execute("ALTER TABLE comments ADD COLUMN IF NOT EXISTS principal TEXT DEFAULT ''")

        # Ensure the conflict targets used when saving results/comments exist.
        con.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS results_student_session_term_subject_uq
            ON results(student_id, session_name, term, subject)
        """)
        con.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS comments_student_session_term_uq
            ON comments(student_id, session_name, term)
        """)

        con.execute("""
            INSERT INTO admins (username, password_hash)
            VALUES (%s, %s)
            ON CONFLICT (username)
            DO UPDATE SET password_hash = EXCLUDED.password_hash
        """, (username, generate_password_hash(password)))


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
            return "Invalid form token. Please go back and try again.", 400


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_id"):
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapper


def grade(total):
    if total >= 75:
        return "A"
    if total >= 65:
        return "B"
    if total >= 50:
        return "C"
    if total >= 40:
        return "D"
    return "F"


@app.route("/")
def home():
    return render_template("home.html")


@app.route("/check-result", methods=["GET", "POST"])
def check_result():
    result_data = None
    if request.method == "POST":
        admission = request.form.get("admission_no", "").strip()
        pin = request.form.get("pin", "").strip()
        session_name = request.form.get("session_name", "").strip()
        term = request.form.get("term", "").strip()

        with db() as con:
            student = con.execute(
                "SELECT * FROM students WHERE admission_no=%s", (admission,)
            ).fetchone()

            if student and student.get("pin_hash") and check_password_hash(student["pin_hash"], pin):
                rows = con.execute("""
                    SELECT * FROM results
                    WHERE student_id=%s AND session_name=%s AND term=%s
                    ORDER BY subject
                """, (student["id"], session_name, term)).fetchall()

                comment = con.execute("""
                    SELECT * FROM comments
                    WHERE student_id=%s AND session_name=%s AND term=%s
                """, (student["id"], session_name, term)).fetchone()

                if rows:
                    subjects = []
                    ca_max, exam_max = SCORE_LIMITS[student["section"]]
                    for row in rows:
                        total = float(row["ca"] or 0) + float(row["exam"] or 0)
                        subjects.append({**dict(row), "total": total, "grade": grade(total)})

                    result_data = {
                        "student": student,
                        "subjects": subjects,
                        "total": sum(item["total"] for item in subjects),
                        "average": sum(item["total"] for item in subjects) / len(subjects),
                        "comment": comment,
                        "session_name": session_name,
                        "term": term,
                        "ca_max": ca_max,
                        "exam_max": exam_max
                    }
                else:
                    flash("No result was found for the selected session and term.", "warning")
            else:
                flash("Admission number or PIN is incorrect.", "error")

    return render_template("check_result.html", result=result_data, terms=TERMS)


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with db() as con:
            admin = con.execute(
                "SELECT * FROM admins WHERE username=%s", (username,)
            ).fetchone()

        if admin and check_password_hash(admin["password_hash"], password):
            session.clear()
            session["admin_id"] = admin["id"]
            session["csrf"] = secrets.token_urlsafe(24)
            return redirect(url_for("admin_dashboard"))

        flash("Login details are incorrect.", "error")

    return render_template("admin_login.html")


@app.route("/admin/logout", methods=["POST"])
@admin_required
def admin_logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/admin")
@admin_required
def admin_dashboard():
    with db() as con:
        students = con.execute("""
            SELECT * FROM students
            ORDER BY section, class_name, full_name
        """).fetchall()
        result_count = con.execute(
            "SELECT COUNT(*) AS n FROM results"
        ).fetchone()["n"]

    return render_template(
        "admin.html", students=students,
        result_count=result_count, sections=SECTIONS, subjects=SUBJECTS
    )


@app.route("/admin/student", methods=["POST"])
@admin_required
def add_student():
    admission = request.form.get("admission_no", "").strip()
    name = request.form.get("full_name", "").strip()
    section = request.form.get("section", "")
    class_name = request.form.get("class_name", "").strip()
    pin = request.form.get("pin", "").strip()

    if not all([admission, name, class_name, pin]) or section not in SECTIONS:
        flash("Complete all student fields.", "error")
        return redirect(url_for("admin_dashboard"))

    try:
        with db() as con:
            con.execute("""
                INSERT INTO students
                    (admission_no, full_name, section, class_name, pin_hash)
                VALUES (%s, %s, %s, %s, %s)
            """, (admission, name, section, class_name, generate_password_hash(pin)))

        flash("Student added successfully. Give the PIN to the parent/guardian securely.", "success")
    except psycopg.IntegrityError:
        flash("That admission number already exists.", "error")

    return redirect(url_for("admin_dashboard"))
@app.route("/admin/student/<int:student_id>/edit", methods=["POST"])
@admin_required
def edit_student(student_id):
    name = request.form.get("full_name", "").strip()

    if not name:
        flash("Student name cannot be empty.", "error")
        return redirect(url_for("admin_dashboard"))

    with db() as con:
        con.execute(
            "UPDATE students SET full_name=%s WHERE id=%s",
            (name, student_id)
        )

    flash("Student name updated successfully.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/result", methods=["POST"])
@admin_required
def add_result():
    student_id = request.form.get("student_id", "")
    session_name = request.form.get("session_name", "").strip()
    term = request.form.get("term", "")
    subject = request.form.get("subject", "").strip()

    if not all([student_id, session_name, subject]) or term not in TERMS:
        flash("Complete all result fields.", "error")
        return redirect(url_for("admin_dashboard"))

    with db() as con:
        student = con.execute(
            "SELECT section FROM students WHERE id=%s", (student_id,)
        ).fetchone()

    if not student or student["section"] not in SCORE_LIMITS:
        flash("Choose a valid Primary or Secondary student.", "error")
        return redirect(url_for("admin_dashboard"))

    ca_max, exam_max = SCORE_LIMITS[student["section"]]
    try:
        ca = float(request.form.get("ca", ""))
        exam = float(request.form.get("exam", ""))
        if ca < 0 or exam < 0 or ca > ca_max or exam > exam_max:
            raise ValueError()
    except ValueError:
        flash(f"Enter valid scores: CA must be 0–{ca_max} and exam 0–{exam_max}.", "error")
        return redirect(url_for("admin_dashboard"))

    with db() as con:
        con.execute("""
            INSERT INTO results
                (student_id, session_name, term, subject, ca, exam, teacher_remark)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (student_id, session_name, term, subject)
            DO UPDATE SET
                ca=EXCLUDED.ca,
                exam=EXCLUDED.exam,
                teacher_remark=EXCLUDED.teacher_remark
        """, (
            student_id, session_name, term, subject, ca, exam,
            request.form.get("teacher_remark", "").strip()
        ))

    flash("Result saved.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/comments", methods=["POST"])
@admin_required
def save_comments():
    student_id = request.form.get("student_id", "")
    session_name = request.form.get("session_name", "").strip()
    term = request.form.get("term", "")

    if not student_id or not session_name or term not in TERMS:
        flash("Complete student, session and term.", "error")
        return redirect(url_for("admin_dashboard"))

    with db() as con:
        con.execute("""
            INSERT INTO comments
                (student_id, session_name, term, class_teacher, principal)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (student_id, session_name, term)
            DO UPDATE SET
                class_teacher=EXCLUDED.class_teacher,
                principal=EXCLUDED.principal
        """, (
            student_id, session_name, term,
            request.form.get("class_teacher", "").strip(),
            request.form.get("principal", "").strip()
        ))

    flash("Comments saved.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/import", methods=["POST"])
@admin_required
def import_csv():
    file = request.files.get("file")
    if not file or not file.filename.lower().endswith(".csv"):
        flash("Choose a CSV file.", "error")
        return redirect(url_for("admin_dashboard"))

    try:
        stream = io.StringIO(file.stream.read().decode("utf-8-sig"))
        reader = csv.DictReader(stream)
        required = {
            "admission_no", "full_name", "section", "class_name",
            "pin", "session", "term", "subject", "ca", "exam"
        }

        if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
            raise ValueError("CSV headers are missing or incorrect. Use the sample CSV format.")

        count = 0
        with db() as con:
            for row in reader:
                section = row["section"].strip()
                term = row["term"].strip()

                if section not in SECTIONS or term not in TERMS:
                    raise ValueError("Invalid section or term in CSV.")

                ca = float(row["ca"])
                exam = float(row["exam"])
                ca_max, exam_max = SCORE_LIMITS[section]

                if not (0 <= ca <= ca_max and 0 <= exam <= exam_max):
                    raise ValueError(
                        f"{section} scores must use CA 0–{ca_max} and exam 0–{exam_max}."
                    )

                admission = row["admission_no"].strip()
                con.execute("""
                    INSERT INTO students
                        (admission_no, full_name, section, class_name, pin_hash)
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (admission_no)
                    DO UPDATE SET
                        full_name=EXCLUDED.full_name,
                        section=EXCLUDED.section,
                        class_name=EXCLUDED.class_name,
                        pin_hash=EXCLUDED.pin_hash
                """, (
                    admission, row["full_name"].strip(), section,
                    row["class_name"].strip(),
                    generate_password_hash(row["pin"].strip())
                ))

                student = con.execute(
                    "SELECT id FROM students WHERE admission_no=%s", (admission,)
                ).fetchone()

                con.execute("""
                    INSERT INTO results
                        (student_id, session_name, term, subject, ca, exam, teacher_remark)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (student_id, session_name, term, subject)
                    DO UPDATE SET
                        ca=EXCLUDED.ca,
                        exam=EXCLUDED.exam,
                        teacher_remark=EXCLUDED.teacher_remark
                """, (
                    student["id"], row["session"].strip(), term,
                    row["subject"].strip(), ca, exam,
                    row.get("teacher_remark", "").strip()
                ))
                count += 1

        flash(f"Imported {count} subject-result rows.", "success")
    except Exception as error:
        flash(f"Import failed: {error}", "error")

    return redirect(url_for("admin_dashboard"))


@app.route("/sample.csv")
@admin_required
def sample_csv():
    content = (
        "admission_no,full_name,section,class_name,pin,session,term,subject,ca,exam,teacher_remark\n"
        "TG001,Sample Student,Primary,Primary 5,482913,2026/2027,First Term,English,32,48,Good effort\n"
    )
    response = make_response(content)
    response.headers["Content-Disposition"] = (
        "attachment; filename=total_grace_sample_results.csv"
    )
    response.headers["Content-Type"] = "text/csv"
    return response


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


init_db()

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
