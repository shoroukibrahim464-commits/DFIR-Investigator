import sqlite3
import os
import hashlib
import uuid
import json
import shutil
import re
from analysis_engine import analyze_file, calculate_hash

from datetime import datetime

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    abort,
    g,
    send_file,
    session,
    jsonify
)

from werkzeug.utils import secure_filename

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from werkzeug.security import generate_password_hash

from database import get_db, close_db, init_db

from timeline_engine import extract_timeline_events, normalize_timestamp
# ---------------------------------------
# Flask Application
# ---------------------------------------

app = Flask(__name__)

# Secret key for Flask sessions and flash messages
app.config["SECRET_KEY"] = (
    os.environ.get("FLASK_SECRET_KEY")
    or "dfir-investigator-dev-secret-change-this-123456789"
)

app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024

UPLOAD_FOLDER = os.path.join(
    app.instance_path,
    "uploads",
    "originals"
)

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# Allowed evidence formats for this phase
ALLOWED_EXTENSIONS = {
    "txt", "log", "csv", "json", "xml",
    "eml", "pdf", "docx", "xlsx",
    "jpg", "jpeg", "png"
}


# Server-side email format check
EMAIL_PATTERN = re.compile(
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"
)

# Pages that can be opened without logging in
PUBLIC_ENDPOINTS = {"login", "register", "static"}


# ---------------------------------------
# Database Setup
# ---------------------------------------

app.teardown_appcontext(close_db)

with app.app_context():
    init_db()


with app.app_context():
    init_db()


# ---------------------------------------
# Helper Functions
# ---------------------------------------

def current_time():

    return datetime.now().astimezone().isoformat(
        timespec="seconds"
    )


def get_case(case_id):

    db = get_db()

    case = db.execute(
        "SELECT * FROM cases WHERE id = ?",
        (case_id,)
    ).fetchone()

    if case is None:
        abort(404)

    return case


def get_evidence(evidence_id):

    db = get_db()

    evidence = db.execute(
        "SELECT * FROM evidence WHERE id = ?",
        (evidence_id,)
    ).fetchone()

    if evidence is None:
        abort(404)

    return evidence


def calculate_sha256(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        # Read in small chunks to support large files
        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):

            sha256.update(chunk)

    return sha256.hexdigest()


def allowed_file(filename):

    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_EXTENSIONS
    )


def record_custody(evidence_id, action, details):

    db = get_db()

    db.execute("""
        INSERT INTO chain_of_custody
        (evidence_id, action, details, action_time)

        VALUES (?, ?, ?, ?)
    """, (
        evidence_id,
        action,
        details,
        current_time()
    ))

    db.commit()


def count_iocs(db):
    """Count distinct IOCs in the latest analysis of each evidence file."""

    rows = db.execute("""
        SELECT analysis_json
        FROM analysis_results
        WHERE id IN (
            SELECT MAX(id)
            FROM analysis_results
            GROUP BY evidence_id
        )
    """).fetchall()

    found = set()

    for row in rows:
        iocs = json.loads(row["analysis_json"]).get("iocs", {})

        for category, values in iocs.items():
            found.update((category, value) for value in values)

    return len(found)


# ---------------------------------------
# Phase 5: User Login
# ---------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Please enter your username and password.", "error")
            return redirect(url_for("login"))

        db = get_db()

        user = db.execute("""
            SELECT *
            FROM users
            WHERE username = ? COLLATE NOCASE
        """, (username,)).fetchone()

        if user is None or not check_password_hash(
            user["password_hash"],
            password
        ):
            flash("Invalid username or password.", "error")
            return redirect(url_for("login"))

        session.clear()
        session["user_id"] = user["id"]

        flash("Login successful. Welcome!", "success")

        return redirect(url_for("dashboard"))

    return render_template("login.html")


# ---------------------------------------
# Phase 5: User Logout
# ---------------------------------------

@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    flash("You have been logged out.", "success")

    return redirect(url_for("login"))


# ---------------------------------------
# Phase 5: Load Logged-in User
# ---------------------------------------

@app.before_request
def load_logged_in_user():

    # Get the user ID stored in the current session
    user_id = session.get("user_id")

    # Check whether a user is logged in
    if user_id is None:

        g.user = None

    else:

        # Connect to the database
        db = get_db()

        # Retrieve the logged-in user's information
        user = db.execute("""
            SELECT id, username, email, role
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        # If the user no longer exists, clear the session
        if user is None:

            session.clear()

            g.user = None

        else:

            # Make the user's information available
            # throughout the current request
            g.user = user


# ---------------------------------------
# Require Login
# ---------------------------------------

# Runs after load_logged_in_user on every request
@app.before_request
def require_login():

    # Unknown addresses have no endpoint and still return 404
    if request.endpoint is None or request.endpoint in PUBLIC_ENDPOINTS:
        return None

    if g.user is None:

        # AJAX requests get a status code instead of a login page
        if request.path.startswith("/api/"):
            return jsonify({"error": "Login required."}), 401

        flash("Please log in to continue.", "error")
        return redirect(url_for("login"))

# ---------------------------------------
# Investigator Profile
# ---------------------------------------

@app.route("/investigator-profile")
def investigator_profile():

    # Check whether the user is logged in
    if "user_id" not in session:
        flash("Please log in to view your profile.", "error")
        return redirect(url_for("login"))

    # Connect to the database
    db = get_db()

    # Retrieve the logged-in investigator's information
    investigator = db.execute("""
        SELECT id, username, email, role, created_at
        FROM users
        WHERE id = ?
    """, (session["user_id"],)).fetchone()

    # Check whether the account still exists
    if investigator is None:
        session.clear()
        flash("Account not found. Please log in again.", "error")
        return redirect(url_for("login"))

    # Display the profile page
    return render_template(
        "investigator_profile.html",
        investigator=investigator
    )

      
# ---------------------------------------
# Edit Investigator Profile
# ---------------------------------------

@app.route("/investigator-profile/edit", methods=["GET", "POST"])
def edit_investigator_profile():

    # Make sure the user is logged in
    if "user_id" not in session:
        flash("Please log in first.", "error")
        return redirect(url_for("login"))

    db = get_db()

    # Retrieve the current user's information
    investigator = db.execute("""
        SELECT id, username, email, role, created_at
        FROM users
        WHERE id = ?
    """, (session["user_id"],)).fetchone()

    if investigator is None:
        session.clear()
        flash("Account not found.", "error")
        return redirect(url_for("login"))

    if request.method == "POST":

        # Get the updated information
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()

        # Validate required fields
        if not username or not email:
            flash("Please complete all fields.", "error")

        elif len(username) < 3:
            flash("Username must contain at least 3 characters.", "error")

        elif not EMAIL_PATTERN.fullmatch(email):
            flash("Please enter a valid email address.", "error")

        else:
            try:
                # Update the user's information
                db.execute("""
                    UPDATE users
                    SET username = ?, email = ?
                    WHERE id = ?
                """, (
                    username,
                    email,
                    session["user_id"]
                ))

                db.commit()

                flash("Profile updated successfully.", "success")

                return redirect(url_for("investigator_profile"))

            except sqlite3.IntegrityError:
                flash("Username or email already exists.", "error")

    # Display the edit form
    return render_template(
        "edit_investigator_profile.html",
        investigator=investigator
    )
  



# ---------------------------------------
# Dashboard
# ---------------------------------------


# ---------------------------------------
# Phase 5: User Registration
# ---------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    # Check whether the user submitted the registration form
    if request.method == "POST":

        # Get information entered in the form
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        # Check that all fields are completed
        if not username or not email or not password or not confirm_password:
            flash("Please complete all fields.", "error")
            return redirect(url_for("register"))

        # Check username length
        if len(username) < 3:
            flash("Username must contain at least 3 characters.", "error")
            return redirect(url_for("register"))

        # Check email format
        if not EMAIL_PATTERN.fullmatch(email):
            flash("Please enter a valid email address.", "error")
            return redirect(url_for("register"))

        # Check password length
        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return redirect(url_for("register"))

        # Check that both passwords match
        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect(url_for("register"))

        # Hash the password before saving it
        password_hash = generate_password_hash(password)

        # Connect to the database
        db = get_db()

        try:

            # Insert the new user into the database
            db.execute("""
                INSERT INTO users
                (username, email, password_hash, role, created_at)

                VALUES (?, ?, ?, ?, ?)
            """, (
                username,
                email,
                password_hash,
                "investigator",
                current_time()
            ))

            # Save the changes
            db.commit()

            flash("Registration successful. You can now log in.", "success")

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:

            # Username or email already exists
            flash("Username or email already exists.", "error")

            return redirect(url_for("register"))

    # Display the registration page
    return render_template("register.html")



@app.route("/")
def dashboard():

    # Connect to the database
    db = get_db()

    # Get dashboard statistics
    stats = {

        "active_cases": db.execute("""
            SELECT COUNT(*) FROM cases
            WHERE status != 'Closed'
        """).fetchone()[0],

        "total_evidence": db.execute("""
            SELECT COUNT(*) FROM evidence
        """).fetchone()[0],

        "total_alerts": 0,

        "total_iocs": count_iocs(db)
    }

    # Get the five most recently created investigations
    activities = db.execute("""
        SELECT id, case_code, title, status, created_at
        FROM cases
        ORDER BY created_at DESC
        LIMIT 5
    """).fetchall()

    # Send statistics and recent activities to the dashboard
    return render_template(
        "index.html",
        stats=stats,
        activities=activities
    )

# ---------------------------------------
# AJAX: Dashboard Statistics
# ---------------------------------------

@app.route("/api/dashboard-stats")
def dashboard_stats():

    # Connect to the database
    db = get_db()

    # Retrieve the latest dashboard statistics
    stats = {

        "active_cases": db.execute("""
            SELECT COUNT(*) FROM cases
            WHERE status != 'Closed'
        """).fetchone()[0],

        "total_evidence": db.execute("""
            SELECT COUNT(*) FROM evidence
        """).fetchone()[0],

        "total_alerts": 0,

        "total_iocs": count_iocs(db)
    }

    # Convert the Python dictionary into a JSON response
    return jsonify(stats)

# ---------------------------------------
# Phase 2: Case Management
# ---------------------------------------

@app.route("/cases")
def cases():

    db = get_db()

    all_cases = db.execute("""
        SELECT
            cases.*,
            COUNT(evidence.id) AS evidence_count

        FROM cases

        LEFT JOIN evidence
        ON cases.id = evidence.case_id

        GROUP BY cases.id

        ORDER BY cases.id DESC
    """).fetchall()

    return render_template(
        "cases.html",
        cases=all_cases
    )


@app.route("/cases/new", methods=["GET", "POST"])
def create_case():

    if request.method == "POST":

        title = request.form.get("title", "").strip()

        description = request.form.get(
            "description", ""
        ).strip()

        priority = request.form.get("priority")

        if not title:
            flash("Case title is required.", "error")
            return redirect(url_for("create_case"))

        if priority not in [
            "Low", "Medium", "High", "Critical"
        ]:
            flash("Invalid priority.", "error")
            return redirect(url_for("create_case"))

        db = get_db()

        now = current_time()

        cursor = db.execute("""
            INSERT INTO cases
            (
                case_code,
                title,
                description,
                priority,
                status,
                created_at,
                updated_at
            )

            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            "TEMP",
            title,
            description,
            priority,
            "Open",
            now,
            now
        ))

        case_id = cursor.lastrowid

        case_code = (
            f"CASE-{datetime.now().year}-{case_id:03d}"
        )

        db.execute("""
            UPDATE cases
            SET case_code = ?
            WHERE id = ?
        """, (case_code, case_id))

        db.commit()

        flash("Investigation created successfully.", "success")

        return redirect(
            url_for("case_detail", case_id=case_id)
        )

    return render_template("create_case.html")


@app.route("/cases/<int:case_id>")
def case_detail(case_id):

    case = get_case(case_id)

    db = get_db()

    evidence_list = db.execute("""
        SELECT *
        FROM evidence
        WHERE case_id = ?
        ORDER BY id DESC
    """, (case_id,)).fetchall()

    return render_template(
        "case_detail.html",
        case=case,
        evidence_list=evidence_list
    )


@app.route(
    "/cases/<int:case_id>/update-status",
    methods=["POST"]
)
def update_case_status(case_id):

    get_case(case_id)

    status = request.form.get("status")

    if status not in [
        "Open",
        "Under Investigation",
        "Closed"
    ]:
        flash("Invalid case status.", "error")
        return redirect(
            url_for("case_detail", case_id=case_id)
        )

    db = get_db()

    db.execute("""
        UPDATE cases
        SET status = ?, updated_at = ?
        WHERE id = ?
    """, (status, current_time(), case_id))

    db.commit()

    flash("Case status updated.", "success")

    return redirect(
        url_for("case_detail", case_id=case_id)
    )


@app.route(
    "/cases/<int:case_id>/delete",
    methods=["POST"]
)
def delete_case(case_id):

    get_case(case_id)

    db = get_db()

    # Delete stored evidence files belonging to this case
    evidence_list = db.execute("""
        SELECT file_path
        FROM evidence
        WHERE case_id = ?
    """, (case_id,)).fetchall()

    for evidence in evidence_list:

        path = evidence["file_path"]

        if os.path.isfile(path):
            os.remove(path)

    db.execute(
        "DELETE FROM cases WHERE id = ?",
        (case_id,)
    )

    db.commit()

    flash("Case deleted.", "success")

    return redirect(url_for("cases"))


# ---------------------------------------
# Phase 3: Upload Evidence
# ---------------------------------------

@app.route(
    "/cases/<int:case_id>/evidence/upload",
    methods=["GET", "POST"]
)
def upload_evidence(case_id):

    case = get_case(case_id)

    if request.method == "POST":

        uploaded_file = request.files.get("evidence_file")

        if not uploaded_file or not uploaded_file.filename:

            flash("Please select a file.", "error")

            return redirect(
                url_for("upload_evidence", case_id=case_id)
            )

        original_filename = secure_filename(
            uploaded_file.filename
        )

        if not original_filename:

            flash("Invalid filename.", "error")

            return redirect(
                url_for("upload_evidence", case_id=case_id)
            )

        if not allowed_file(original_filename):

            flash("This file type is not supported.", "error")

            return redirect(
                url_for("upload_evidence", case_id=case_id)
            )

        extension = original_filename.rsplit(
            ".", 1
        )[1].lower()

        # Generate a unique storage name
        stored_filename = (
            f"{uuid.uuid4().hex}.{extension}"
        )

        file_path = os.path.join(
            UPLOAD_FOLDER,
            stored_filename
        )

        # Save uploaded bytes without parsing or editing them
        uploaded_file.save(file_path)

        # Calculate SHA-256 immediately after storage
        file_hash = calculate_sha256(file_path)

        file_size = os.path.getsize(file_path)

        db = get_db()

        cursor = db.execute("""
            INSERT INTO evidence
            (
                case_id,
                original_filename,
                stored_filename,
                file_path,
                file_type,
                file_size,
                sha256_hash,
                uploaded_at
            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            case_id,
            original_filename,
            stored_filename,
            file_path,
            extension,
            file_size,
            file_hash,
            current_time()
        ))

        evidence_id = cursor.lastrowid

        db.commit()

        # Record upload in chain of custody
        record_custody(
            evidence_id,
            "Evidence Uploaded",
            f"Original filename: {original_filename}; "
            f"SHA-256: {file_hash}"
        )

        flash("Evidence uploaded successfully.", "success")

        return redirect(
            url_for(
                "evidence_detail",
                evidence_id=evidence_id
            )
        )

    return render_template(
        "create_evidence.html",
        case=case,
        allowed_extensions=sorted(ALLOWED_EXTENSIONS)
    )


# ---------------------------------------
# Phase 3: Evidence List
# ---------------------------------------

@app.route("/evidence")
def evidence_list():

    db = get_db()

    # Retrieve all uploaded evidence and its associated case
    evidence_list = db.execute("""
        SELECT
            evidence.*,
            cases.case_code,
            cases.title AS case_title

        FROM evidence

        JOIN cases
        ON evidence.case_id = cases.id

        ORDER BY evidence.uploaded_at DESC
    """).fetchall()

    return render_template(
        "evidence.html",
        evidence_list=evidence_list
    )


# ---------------------------------------
# Evidence Details
# ---------------------------------------

@app.route("/evidence/<int:evidence_id>")
def evidence_detail(evidence_id):

    evidence = get_evidence(evidence_id)

    db = get_db()

    custody_records = db.execute("""
        SELECT *
        FROM chain_of_custody
        WHERE evidence_id = ?
        ORDER BY id DESC
    """, (evidence_id,)).fetchall()

    return render_template(
        "evidence_detail.html",
        evidence=evidence,
        custody_records=custody_records
    )


# ---------------------------------------
# Download Original Evidence
# ---------------------------------------

@app.route("/evidence/<int:evidence_id>/download")
def download_evidence(evidence_id):

    evidence = get_evidence(evidence_id)

    path = evidence["file_path"]

    if not os.path.isfile(path):
        abort(404)

    return send_file(
        path,
        as_attachment=True,
        download_name=evidence["original_filename"]
    )


# ---------------------------------------
# Verify Evidence Integrity
# ---------------------------------------

@app.route(
    "/evidence/<int:evidence_id>/verify",
    methods=["POST"]
)
def verify_evidence(evidence_id):

    evidence = get_evidence(evidence_id)

    path = evidence["file_path"]

    if not os.path.isfile(path):

        result = "Evidence file is missing."

        action = "Verification Failed"

    else:

        current_hash = calculate_sha256(path)

        original_hash = evidence["sha256_hash"]

        if current_hash == original_hash:

            result = (
                "Integrity verified. The SHA-256 hash matches."
            )

            action = "Integrity Verified"

        else:

            result = (
                "WARNING: The SHA-256 hash does not match."
            )

            action = "Integrity Mismatch"

    record_custody(
        evidence_id,
        action,
        result
    )

    flash(result, "success" if action == "Integrity Verified" else "error")

    return redirect(
        url_for(
            "evidence_detail",
            evidence_id=evidence_id
        )
    )


@app.route("/evidence/<int:evidence_id>/analyze", methods=["POST"])
def analyze_evidence(evidence_id):

    # Find the evidence record
    evidence = get_evidence(evidence_id)

    original_path = evidence["file_path"]

    if not os.path.isfile(original_path):
        flash("Original evidence file was not found.", "error")
        return redirect(url_for(
            "evidence_detail",
            evidence_id=evidence_id
        ))

    # Verify the original before creating an analysis copy
    original_hash = calculate_sha256(original_path)

    if original_hash != evidence["sha256_hash"]:
        flash("Evidence integrity check failed. Analysis stopped.", "error")
        return redirect(url_for(
            "evidence_detail",
            evidence_id=evidence_id
        ))

    # Create a separate working copy
    working_folder = os.path.join(
        app.instance_path,
        "uploads",
        "working"
    )

    os.makedirs(working_folder, exist_ok=True)

    working_path = os.path.join(
        working_folder,
        f"evidence_{evidence_id}_{uuid.uuid4().hex}"
    )

    try:
        shutil.copy2(original_path, working_path)

        # Confirm that the copy matches the original
        if calculate_sha256(working_path) != evidence["sha256_hash"]:
            raise ValueError("Analysis copy does not match original evidence.")

        # Analyze the working copy
        results = analyze_file(
            working_path,
            evidence["original_filename"]
        )

        # Save the results in the database
        db = get_db()

        db.execute("""
            INSERT INTO analysis_results
            (evidence_id, analysis_json, analyzed_at)
            VALUES (?, ?, ?)
        """, (
            evidence_id,
            json.dumps(results, ensure_ascii=False),
            results["analysis_time"]
        ))

        # Record the analysis action
        record_custody(
            evidence_id,
            "Forensic Analysis",
            "Evidence analyzed using a separate working copy."
        )

        db.commit()

        flash("Forensic analysis completed successfully.", "success")

    except Exception as error:
        flash(f"Analysis failed: {error}", "error")

    finally:
        # Remove the temporary working copy
        if os.path.exists(working_path):
            os.remove(working_path)

    return redirect(url_for(
        "evidence_analysis",
        evidence_id=evidence_id
    ))


@app.route("/evidence/<int:evidence_id>/analysis")
def evidence_analysis(evidence_id):

    evidence = get_evidence(evidence_id)

    db = get_db()

    results = db.execute("""
        SELECT *
        FROM analysis_results
        WHERE evidence_id = ?
        ORDER BY id DESC
        LIMIT 1
    """, (evidence_id,)).fetchall()

    analyses = []

    for result in results:
        analyses.append({
            "id": result["id"],
            "analyzed_at": result["analyzed_at"],
            "data": json.loads(result["analysis_json"])
        })

    return render_template(
        "evidence_analysis.html",
        evidence=evidence,
        analyses=analyses
    )

   
@app.route("/cases/<int:case_id>/timeline/generate", methods=["POST"])
def generate_timeline(case_id):

    # Check that the case exists
    case = get_case(case_id)

    db = get_db()

    # Get all evidence belonging to this case
    evidence_list = db.execute("""
        SELECT *
        FROM evidence
        WHERE case_id = ?
        ORDER BY id
    """, (case_id,)).fetchall()

    # Regenerate this case's timeline from scratch
    db.execute("""
        DELETE FROM timeline_events
        WHERE case_id = ?
    """, (case_id,))

    event_count = 0

    for evidence in evidence_list:

        # Add an event for when the evidence was uploaded
        try:
            upload_time, timezone_note = normalize_timestamp(
                evidence["uploaded_at"]
            )

            db.execute("""
                INSERT INTO timeline_events (
                    case_id,
                    evidence_id,
                    event_time,
                    original_timestamp,
                    source_type,
                    description,
                    timezone_note,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                case_id,
                evidence["id"],
                upload_time,
                evidence["uploaded_at"],
                "Evidence Upload",
                f"Evidence uploaded: {evidence['original_filename']}",
                timezone_note,
                current_time()
            ))

            event_count += 1

        except (ValueError, TypeError):
            pass

        # Extract timestamps from the evidence file
        try:
            extracted_events = extract_timeline_events(
                evidence["file_path"],
                evidence["original_filename"],
                evidence["id"],
                case_id
            )

            for event in extracted_events:

                db.execute("""
                    INSERT INTO timeline_events (
                        case_id,
                        evidence_id,
                        event_time,
                        original_timestamp,
                        source_type,
                        description,
                        timezone_note,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    event["case_id"],
                    event["evidence_id"],
                    event["event_time"],
                    event["original_timestamp"],
                    event["source_type"],
                    event["description"],
                    event["timezone_note"],
                    current_time()
                ))

                event_count += 1

        except (OSError, ValueError) as error:
            app.logger.warning(
                "Could not extract timeline events from evidence %s: %s",
                evidence["id"],
                error
            )

    db.commit()

    flash(
        f"Timeline generated successfully. {event_count} events found.",
        "success"
    )

    return redirect(url_for("case_timeline", case_id=case_id))

# ---------------------------------------
# Phase 5: Timeline List
# ---------------------------------------

@app.route("/timeline")
def timeline_list():

    db = get_db()

    cases = db.execute("""
        SELECT id, case_code, title, status, created_at
        FROM cases
        ORDER BY created_at DESC
    """).fetchall()

    return render_template(
        "timeline.html",
        cases=cases
    )


# ---------------------------------------
# Existing Case Timeline route
# ---------------------------------------

@app.route("/cases/<int:case_id>/timeline")
def case_timeline(case_id):

    # Get case information
    case = get_case(case_id)

    db = get_db()

    # Retrieve events in chronological order
    events = db.execute("""
        SELECT
            timeline_events.*,
            evidence.original_filename
        FROM timeline_events
        LEFT JOIN evidence
            ON timeline_events.evidence_id = evidence.id
        WHERE timeline_events.case_id = ?
        ORDER BY timeline_events.event_time ASC,
                 timeline_events.id ASC
    """, (case_id,)).fetchall()

    return render_template(
        "case_timeline.html",
        case=case,
        events=events
    )



# ---------------------------------------
# Phase 5: Forensic Investigation Reports
# ---------------------------------------

@app.route("/reports")
def reports():

    db = get_db()

    # Retrieve all cases
    cases = db.execute("""
        SELECT *
        FROM cases
        ORDER BY created_at DESC
    """).fetchall()

    evidence_reports = []

    # Retrieve evidence and its latest analysis
    evidence_records = db.execute("""
        SELECT
            evidence.*,
            cases.case_code,
            cases.title AS case_title,
            analysis_results.analysis_json,
            analysis_results.analyzed_at

        FROM evidence

        JOIN cases
            ON evidence.case_id = cases.id

        LEFT JOIN analysis_results
            ON analysis_results.id = (
                SELECT MAX(ar.id)
                FROM analysis_results AS ar
                WHERE ar.evidence_id = evidence.id
            )

        ORDER BY evidence.uploaded_at DESC
    """).fetchall()

    # Convert saved JSON analysis into Python dictionaries
    for record in evidence_records:

        evidence = dict(record)

        if evidence["analysis_json"]:

            try:
                evidence["analysis"] = json.loads(
                    evidence["analysis_json"]
                )

            except (json.JSONDecodeError, TypeError):
                evidence["analysis"] = None

        else:
            evidence["analysis"] = None

        evidence_reports.append(evidence)

    # Retrieve chain of custody records
    custody_records = db.execute("""
        SELECT
            chain_of_custody.*,
            evidence.original_filename

        FROM chain_of_custody

        JOIN evidence
            ON chain_of_custody.evidence_id = evidence.id

        ORDER BY chain_of_custody.action_time DESC
    """).fetchall()

    # Retrieve timeline events
    timeline_events = db.execute("""
        SELECT
            timeline_events.*,
            cases.case_code,
            evidence.original_filename

        FROM timeline_events

        JOIN cases
            ON timeline_events.case_id = cases.id

        LEFT JOIN evidence
            ON timeline_events.evidence_id = evidence.id

        ORDER BY timeline_events.event_time DESC
    """).fetchall()

    return render_template(
        "reports.html",
        cases=cases,
        evidence_reports=evidence_reports,
        custody_records=custody_records,
        timeline_events=timeline_events
    )



# ---------------------------------------
# Start Application
# ---------------------------------------

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)

