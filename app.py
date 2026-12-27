from io import BytesIO
from flask import send_file
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
from xml.sax.saxutils import escape
import os
from functools import wraps
from datetime import datetime, timedelta

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)

from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv

from config import get_db_connection


# ---------------- CONFIGURATION ----------------

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("SECRET_KEY missing in .env file")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = 1800

csrf = CSRFProtect(app)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,  # Localhost development ke liye
    PERMANENT_SESSION_LIFETIME=1800
)


# ---------------- ROLE AUTHENTICATION ----------------

def role_required(*allowed_roles):

    def decorator(func):

        @wraps(func)
        def wrapper(*args, **kwargs):

            if "user_id" not in session:
                return redirect(url_for("login"))

            if session.get("role") not in allowed_roles:
                flash("You are not authorized to access this page.", "error")
                return redirect(url_for("dashboard"))

            return func(*args, **kwargs)

        return wrapper

    return decorator


# ---------------- HOME ----------------

@app.route("/")
def home():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# ---------------- STUDENT REGISTRATION ----------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        roll_number = request.form.get("roll_number", "").strip()
        semester = request.form.get("semester", "").strip()
        section = request.form.get("section", "").strip()

        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not all([name, email, roll_number, semester, password]):
            flash("Please fill all required fields.", "error")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect(url_for("register"))

        try:
            semester_number = int(semester)

            if semester_number < 1 or semester_number > 12:
                raise ValueError

        except ValueError:
            flash("Please enter a valid semester.", "error")
            return redirect(url_for("register"))

        connection = get_db_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(url_for("register"))

        cursor = connection.cursor()

        try:

            cursor.execute(
                "SELECT id FROM users WHERE email = %s",
                (email,)
            )

            if cursor.fetchone():
                flash("Email is already registered.", "error")
                return redirect(url_for("register"))

            cursor.execute(
                "SELECT id FROM students WHERE roll_number = %s",
                (roll_number,)
            )

            if cursor.fetchone():
                flash("Roll number is already registered.", "error")
                return redirect(url_for("register"))

            password_hash = generate_password_hash(password)

            cursor.execute(
                """
                INSERT INTO users (name, email, password_hash, role)
                VALUES (%s, %s, %s, 'student')
                """,
                (name, email, password_hash)
            )

            user_id = cursor.lastrowid

            cursor.execute(
                """
                INSERT INTO students
                (user_id, roll_number, semester, section)
                VALUES (%s, %s, %s, %s)
                """,
                (user_id, roll_number, semester_number, section or None)
            )

            connection.commit()

            flash("Registration successful. Please login.", "success")
            return redirect(url_for("login"))

        except Exception:

            connection.rollback()
            app.logger.exception("Registration error")

            flash("Registration failed. Please try again.", "error")
            return redirect(url_for("register"))

        finally:
            cursor.close()
            connection.close()

    return render_template("auth/register.html")


# ---------------- LOGIN ----------------


@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Enter email and password.", "error")
            return redirect(url_for("login"))

        connection = get_db_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(url_for("login"))

        cursor = connection.cursor(dictionary=True)

        try:
            cursor.execute(
                """
                SELECT id, name, email, password_hash, role
                FROM users
                WHERE email = %s
                """,
                (email,)
            )

            user = cursor.fetchone()

            if user and check_password_hash(
                user["password_hash"], password
            ):

                session.clear()

                session["user_id"] = user["id"]
                session["name"] = user["name"]
                session["email"] = user["email"]
                session["role"] = user["role"]

                session.permanent = True

                return redirect(url_for("dashboard"))

            else:
                flash("Invalid email or password.", "error")
                return redirect(url_for("login"))

        finally:
            cursor.close()
            connection.close()

    return render_template("auth/login.html")


# ---------------- MAIN DASHBOARD REDIRECTION ----------------

@app.route("/dashboard")
@role_required("admin", "faculty", "student")
def dashboard():

    role = session.get("role")

    if role == "admin":
        return redirect(url_for("admin_dashboard"))

    elif role == "faculty":
         return redirect(url_for("faculty_dashboard"))

    elif role == "student":
        return redirect(url_for("student_dashboard")
        )

    return redirect(url_for("login"))


# ---------------- ADMIN DASHBOARD ----------------

@app.route("/admin")
@role_required("admin")
def admin_dashboard():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("login"))

    cursor = connection.cursor(dictionary=True)

    try:

        cursor.execute("SELECT COUNT(*) AS total FROM students")
        total_students = cursor.fetchone()["total"]

        cursor.execute("SELECT COUNT(*) AS total FROM faculty")
        total_faculty = cursor.fetchone()["total"]

        cursor.execute("SELECT COUNT(*) AS total FROM courses")
        total_courses = cursor.fetchone()["total"]

        cursor.execute("SELECT COUNT(*) AS total FROM subjects")
        total_subjects = cursor.fetchone()["total"]

        cursor.execute("SELECT COUNT(*) AS total FROM assessments")
        total_assessments = cursor.fetchone()["total"]

        cursor.execute(
            """
            SELECT
                u.name,
                u.email,
                s.roll_number,
                s.semester
            FROM users u
            INNER JOIN students s ON u.id = s.user_id
            ORDER BY u.id DESC
            LIMIT 5
            """
        )

        recent_students = cursor.fetchall()

        return render_template(
            "admin/index.html",
            total_students=total_students,
            total_faculty=total_faculty,
            total_courses=total_courses,
            total_subjects=total_subjects,
            total_assessments=total_assessments,
            recent_students=recent_students
        )

    except Exception:

        app.logger.exception("Admin dashboard error")
        flash("Unable to load admin dashboard.", "error")
        return redirect(url_for("login"))

    finally:
        cursor.close()
        connection.close()


# ---------------- STUDENT MANAGEMENT ----------------

@app.route("/admin/students")
@role_required("admin")
def manage_students():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("admin_dashboard"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                s.id,
                s.roll_number,
                s.semester,
                s.section,
                u.name,
                u.email
            FROM students s
            JOIN users u ON s.user_id = u.id
            ORDER BY s.id DESC
        """)

        students = cursor.fetchall()

        return render_template(
            "admin/students.html",
            students=students
        )

    finally:
        cursor.close()
        connection.close()


@app.route("/admin/students/add", methods=["GET", "POST"])
@role_required("admin")
def add_student():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        roll_number = request.form.get("roll_number", "").strip()
        semester = request.form.get("semester", "").strip()
        section = request.form.get("section", "").strip()
        password = request.form.get("password", "")

        if not all([name, email, roll_number, semester, password]):
            flash("Please fill all required fields.", "error")
            return redirect(url_for("add_student"))

        if len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
            return redirect(url_for("add_student"))

        try:
            semester_number = int(semester)
            if not 1 <= semester_number <= 12:
                raise ValueError
        except ValueError:
            flash("Enter a valid semester between 1 and 12.", "error")
            return redirect(url_for("add_student"))

        connection = get_db_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(url_for("add_student"))

        cursor = connection.cursor()

        try:
            cursor.execute(
                "SELECT id FROM users WHERE email = %s",
                (email,)
            )
            if cursor.fetchone():
                flash("Email already exists.", "error")
                return redirect(url_for("add_student"))

            cursor.execute(
                "SELECT id FROM students WHERE roll_number = %s",
                (roll_number,)
            )
            if cursor.fetchone():
                flash("Roll number already exists.", "error")
                return redirect(url_for("add_student"))

            password_hash = generate_password_hash(password)

            cursor.execute("""
                INSERT INTO users (name, email, password_hash, role)
                VALUES (%s, %s, %s, 'student')
            """, (name, email, password_hash))

            user_id = cursor.lastrowid

            cursor.execute("""
                INSERT INTO students
                (user_id, roll_number, semester, section)
                VALUES (%s, %s, %s, %s)
            """, (
                user_id,
                roll_number,
                semester_number,
                section or None
            ))

            connection.commit()
            flash("Student added successfully!", "success")
            return redirect(url_for("manage_students"))

        except Exception:
            connection.rollback()
            app.logger.exception("Add student error")
            flash("Could not add student. Please check the details.", "error")
            return redirect(url_for("add_student"))

        finally:
            cursor.close()
            connection.close()

    return render_template("admin/add_student.html")


# ---------------- EDIT STUDENT ----------------

@app.route("/admin/students/edit/<int:student_id>", methods=["GET", "POST"])
@role_required("admin")
def edit_student(student_id):

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("manage_students"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT s.id, s.user_id, s.roll_number, s.semester,
                   s.section, u.name, u.email
            FROM students s
            JOIN users u ON s.user_id = u.id
            WHERE s.id = %s
        """, (student_id,))

        student = cursor.fetchone()

        if not student:
            flash("Student not found.", "error")
            return redirect(url_for("manage_students"))

        if request.method == "POST":

            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            roll_number = request.form.get("roll_number", "").strip()
            semester = request.form.get("semester", "").strip()
            section = request.form.get("section", "").strip()

            if not all([name, email, roll_number, semester]):
                flash("Please fill all required fields.", "error")
                return redirect(url_for("edit_student", student_id=student_id))

            try:
                semester_number = int(semester)
                if not 1 <= semester_number <= 12:
                    raise ValueError
            except ValueError:
                flash("Enter a valid semester between 1 and 12.", "error")
                return redirect(url_for("edit_student", student_id=student_id))

            cursor.execute("""
                SELECT id FROM users
                WHERE email = %s AND id != %s
            """, (email, student["user_id"]))

            if cursor.fetchone():
                flash("Email is already used by another account.", "error")
                return redirect(url_for("edit_student", student_id=student_id))

            cursor.execute("""
                SELECT id FROM students
                WHERE roll_number = %s AND id != %s
            """, (roll_number, student_id))

            if cursor.fetchone():
                flash("Roll number is already in use.", "error")
                return redirect(url_for("edit_student", student_id=student_id))

            cursor.execute("""
                UPDATE users
                SET name = %s, email = %s
                WHERE id = %s
            """, (name, email, student["user_id"]))

            cursor.execute("""
                UPDATE students
                SET roll_number = %s, semester = %s, section = %s
                WHERE id = %s
            """, (roll_number, semester_number, section or None, student_id))

            connection.commit()

            flash("Student details updated successfully!", "success")
            return redirect(url_for("manage_students"))

        return render_template("admin/edit_student.html", student=student)

    except Exception:
        connection.rollback()
        app.logger.exception("Edit student error")
        flash("Could not update student details.", "error")
        return redirect(url_for("manage_students"))

    finally:
        cursor.close()
        connection.close()


# ---------------- DELETE STUDENT ----------------

@app.route("/admin/students/delete/<int:student_id>", methods=["POST"])
@role_required("admin")
def delete_student(student_id):

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("manage_students"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute(
            "SELECT user_id FROM students WHERE id = %s",
            (student_id,)
        )

        student = cursor.fetchone()

        if not student:
            flash("Student not found.", "error")
            return redirect(url_for("manage_students"))

        # Deleting the user also deletes the student profile
        # because students.user_id has ON DELETE CASCADE.
        cursor.execute(
            "DELETE FROM users WHERE id = %s",
            (student["user_id"],)
        )

        connection.commit()

        flash("Student deleted successfully.", "success")

    except Exception:
        connection.rollback()
        app.logger.exception("Delete student error")
        flash("Could not delete student. Check linked records.", "error")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("manage_students"))

# ---------------- FACULTY MANAGEMENT ----------------

@app.route("/admin/faculty")
@role_required("admin")
def manage_faculty():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("admin_dashboard"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT f.id, f.employee_id, f.department, u.name, u.email
            FROM faculty f
            JOIN users u ON f.user_id = u.id
            ORDER BY f.id DESC
        """)

        faculty_members = cursor.fetchall()

        return render_template(
            "admin/faculty.html",
            faculty_members=faculty_members
        )

    finally:
        cursor.close()
        connection.close()


@app.route("/admin/faculty/add", methods=["GET", "POST"])
@role_required("admin")
def add_faculty():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        employee_id = request.form.get("employee_id", "").strip()
        department = request.form.get("department", "").strip()
        password = request.form.get("password", "")

        if not all([name, email, employee_id, department, password]):
            flash("Please fill all required fields.", "error")
            return redirect(url_for("add_faculty"))

        if len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
            return redirect(url_for("add_faculty"))

        connection = get_db_connection()

        if connection is None:
            flash("Database connection failed.", "error")
            return redirect(url_for("add_faculty"))

        cursor = connection.cursor()

        try:
            cursor.execute(
                "SELECT id FROM users WHERE email = %s",
                (email,)
            )
            if cursor.fetchone():
                flash("Email already exists.", "error")
                return redirect(url_for("add_faculty"))

            cursor.execute(
                "SELECT id FROM faculty WHERE employee_id = %s",
                (employee_id,)
            )
            if cursor.fetchone():
                flash("Employee ID already exists.", "error")
                return redirect(url_for("add_faculty"))

            password_hash = generate_password_hash(password)

            cursor.execute("""
                INSERT INTO users (name, email, password_hash, role)
                VALUES (%s, %s, %s, 'faculty')
            """, (name, email, password_hash))

            user_id = cursor.lastrowid

            cursor.execute("""
                INSERT INTO faculty (user_id, employee_id, department)
                VALUES (%s, %s, %s)
            """, (user_id, employee_id, department))

            connection.commit()

            flash("Faculty account created successfully!", "success")
            return redirect(url_for("manage_faculty"))

        except Exception:
            connection.rollback()
            app.logger.exception("Add faculty error")
            flash("Could not create faculty account.", "error")
            return redirect(url_for("add_faculty"))

        finally:
            cursor.close()
            connection.close()

    return render_template("admin/add_faculty.html")


@app.route("/admin/faculty/edit/<int:faculty_id>", methods=["GET", "POST"])
@role_required("admin")
def edit_faculty(faculty_id):

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("manage_faculty"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT f.id, f.user_id, f.employee_id, f.department,
                   u.name, u.email
            FROM faculty f
            JOIN users u ON f.user_id = u.id
            WHERE f.id = %s
        """, (faculty_id,))

        faculty_member = cursor.fetchone()

        if not faculty_member:
            flash("Faculty member not found.", "error")
            return redirect(url_for("manage_faculty"))

        if request.method == "POST":

            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            employee_id = request.form.get("employee_id", "").strip()
            department = request.form.get("department", "").strip()

            if not all([name, email, employee_id, department]):
                flash("Please fill all required fields.", "error")
                return redirect(url_for("edit_faculty", faculty_id=faculty_id))

            cursor.execute("""
                SELECT id FROM users
                WHERE email = %s AND id != %s
            """, (email, faculty_member["user_id"]))

            if cursor.fetchone():
                flash("Email is already used by another account.", "error")
                return redirect(url_for("edit_faculty", faculty_id=faculty_id))

            cursor.execute("""
                SELECT id FROM faculty
                WHERE employee_id = %s AND id != %s
            """, (employee_id, faculty_id))

            if cursor.fetchone():
                flash("Employee ID is already in use.", "error")
                return redirect(url_for("edit_faculty", faculty_id=faculty_id))

            cursor.execute("""
                UPDATE users
                SET name = %s, email = %s
                WHERE id = %s
            """, (name, email, faculty_member["user_id"]))

            cursor.execute("""
                UPDATE faculty
                SET employee_id = %s, department = %s
                WHERE id = %s
            """, (employee_id, department, faculty_id))

            connection.commit()

            flash("Faculty details updated successfully!", "success")
            return redirect(url_for("manage_faculty"))

        return render_template(
            "admin/edit_faculty.html",
            faculty_member=faculty_member
        )

    except Exception:
        connection.rollback()
        app.logger.exception("Edit faculty error")
        flash("Could not update faculty details.", "error")
        return redirect(url_for("manage_faculty"))

    finally:
        cursor.close()
        connection.close()


@app.route("/admin/faculty/delete/<int:faculty_id>", methods=["POST"])
@role_required("admin")
def delete_faculty(faculty_id):

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("manage_faculty"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute(
            "SELECT user_id FROM faculty WHERE id = %s",
            (faculty_id,)
        )

        faculty_member = cursor.fetchone()

        if not faculty_member:
            flash("Faculty member not found.", "error")
            return redirect(url_for("manage_faculty"))

        cursor.execute(
            "DELETE FROM users WHERE id = %s",
            (faculty_member["user_id"],)
        )

        connection.commit()

        flash("Faculty account deleted successfully.", "success")

    except Exception:
        connection.rollback()
        app.logger.exception("Delete faculty error")
        flash("Could not delete faculty account. Check linked records.", "error")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("manage_faculty"))


# ---------------- COURSE AND SUBJECT MANAGEMENT ----------------

@app.route("/admin/academics", methods=["GET", "POST"])
@role_required("admin")
def manage_academics():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("admin_dashboard"))

    cursor = connection.cursor(dictionary=True)

    try:

        if request.method == "POST":

            action = request.form.get("action")

            # ADD COURSE
            if action == "add_course":

                course_name = request.form.get("course_name", "").strip()
                course_code = request.form.get("course_code", "").strip().upper()

                if not course_name or not course_code:
                    flash("Enter course name and course code.", "error")
                    return redirect(url_for("manage_academics"))

                cursor.execute("""
                    INSERT INTO courses (course_name, course_code)
                    VALUES (%s, %s)
                """, (course_name, course_code))

                connection.commit()
                flash("Course added successfully!", "success")

            # ADD SUBJECT
            elif action == "add_subject":

                subject_name = request.form.get("subject_name", "").strip()
                subject_code = request.form.get("subject_code", "").strip().upper()
                course_id = request.form.get("course_id", "").strip()
                faculty_id = request.form.get("faculty_id", "").strip()

                if not all([subject_name, subject_code, course_id]):
                    flash("Enter subject name, code and select a course.", "error")
                    return redirect(url_for("manage_academics"))

                try:
                    course_id = int(course_id)
                    faculty_id = int(faculty_id) if faculty_id else None
                except ValueError:
                    flash("Invalid course or faculty selection.", "error")
                    return redirect(url_for("manage_academics"))

                cursor.execute(
                    "SELECT id FROM courses WHERE id = %s",
                    (course_id,)
                )

                if not cursor.fetchone():
                    flash("Selected course does not exist.", "error")
                    return redirect(url_for("manage_academics"))

                if faculty_id is not None:
                    cursor.execute(
                        "SELECT id FROM faculty WHERE id = %s",
                        (faculty_id,)
                    )

                    if not cursor.fetchone():
                        flash("Selected faculty member does not exist.", "error")
                        return redirect(url_for("manage_academics"))

                cursor.execute("""
                    INSERT INTO subjects
                    (course_id, faculty_id, subject_name, subject_code)
                    VALUES (%s, %s, %s, %s)
                """, (
                    course_id,
                    faculty_id,
                    subject_name,
                    subject_code
                ))

                connection.commit()
                flash("Subject added successfully!", "success")

            else:
                flash("Invalid action.", "error")

            return redirect(url_for("manage_academics"))

        # FETCH COURSES
        cursor.execute("""
            SELECT id, course_name, course_code
            FROM courses
            ORDER BY id DESC
        """)
        courses = cursor.fetchall()

        # FETCH FACULTY
        cursor.execute("""
            SELECT f.id, f.employee_id, u.name
            FROM faculty f
            JOIN users u ON f.user_id = u.id
            ORDER BY u.name
        """)
        faculty_members = cursor.fetchall()

        # FETCH SUBJECTS
        cursor.execute("""
            SELECT
                s.id,
                s.subject_name,
                s.subject_code,
                c.course_name,
                u.name AS faculty_name
            FROM subjects s
            JOIN courses c ON s.course_id = c.id
            LEFT JOIN faculty f ON s.faculty_id = f.id
            LEFT JOIN users u ON f.user_id = u.id
            ORDER BY s.id DESC
        """)
        subjects = cursor.fetchall()

        return render_template(
            "admin/academics.html",
            courses=courses,
            faculty_members=faculty_members,
            subjects=subjects
        )

    except Exception:
        connection.rollback()
        app.logger.exception("Academic management error")
        flash("Unable to complete the operation. Check for duplicate course or subject codes.", "error")
        return redirect(url_for("manage_academics"))

    finally:
        cursor.close()
        connection.close()

# ---------------- FACULTY DASHBOARD ----------------

@app.route("/faculty")
@role_required("faculty")
def faculty_dashboard():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("login"))

    cursor = connection.cursor(dictionary=True)

    try:
        # Find faculty profile of logged-in user
        cursor.execute("""
            SELECT id, employee_id, department
            FROM faculty
            WHERE user_id = %s
        """, (session["user_id"],))

        faculty_member = cursor.fetchone()

        if not faculty_member:
            session.clear()
            flash("Faculty profile not found. Contact administrator.", "error")
            return redirect(url_for("login"))

        faculty_id = faculty_member["id"]

        # Assigned subjects
        cursor.execute("""
            SELECT
                s.id,
                s.subject_name,
                s.subject_code,
                c.course_name
            FROM subjects s
            JOIN courses c ON s.course_id = c.id
            WHERE s.faculty_id = %s
            ORDER BY s.subject_name
        """, (faculty_id,))

        assigned_subjects = cursor.fetchall()

        # Total assessments created by this faculty
        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM assessments
            WHERE faculty_id = %s
        """, (faculty_id,))

        total_assessments = cursor.fetchone()["total"]

        # Recent assessments
        cursor.execute("""
            SELECT
                a.id,
                a.title,
                a.assessment_type,
                a.total_marks,
                a.status,
                a.created_at,
                s.subject_name
            FROM assessments a
            JOIN subjects s ON a.subject_id = s.id
            WHERE a.faculty_id = %s
            ORDER BY a.id DESC
            LIMIT 5
        """, (faculty_id,))

        recent_assessments = cursor.fetchall()

        return render_template(
            "faculty/index.html",
            faculty_member=faculty_member,
            assigned_subjects=assigned_subjects,
            total_subjects=len(assigned_subjects),
            total_assessments=total_assessments,
            recent_assessments=recent_assessments
        )

    finally:
        cursor.close()
        connection.close()


# ---------------- FACULTY ASSESSMENT MANAGEMENT ----------------

@app.route("/faculty/assessments")
@role_required("faculty")
def faculty_assessments():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("faculty_dashboard"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT id
            FROM faculty
            WHERE user_id = %s
        """, (session["user_id"],))

        faculty_member = cursor.fetchone()

        if not faculty_member:
            flash("Faculty profile not found.", "error")
            return redirect(url_for("login"))

        faculty_id = faculty_member["id"]

        cursor.execute("""
            SELECT
                a.id,
                a.title,
                a.assessment_type,
                a.total_marks,
                a.duration_minutes,
                a.start_time,
                a.end_time,
                a.status,
                s.subject_name,
                s.subject_code
            FROM assessments a
            JOIN subjects s ON a.subject_id = s.id
            WHERE a.faculty_id = %s
            ORDER BY a.id DESC
        """, (faculty_id,))

        assessments = cursor.fetchall()

        return render_template(
            "faculty/assessments.html",
            assessments=assessments
        )

    finally:
        cursor.close()
        connection.close()


@app.route("/faculty/assessments/create", methods=["GET", "POST"])
@role_required("faculty")
def create_assessment():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("faculty_dashboard"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT id
            FROM faculty
            WHERE user_id = %s
        """, (session["user_id"],))

        faculty_member = cursor.fetchone()

        if not faculty_member:
            flash("Faculty profile not found.", "error")
            return redirect(url_for("login"))

        faculty_id = faculty_member["id"]

        cursor.execute("""
            SELECT id, subject_name, subject_code
            FROM subjects
            WHERE faculty_id = %s
            ORDER BY subject_name
        """, (faculty_id,))

        subjects = cursor.fetchall()

        if request.method == "POST":

            title = request.form.get("title", "").strip()
            description = request.form.get("description", "").strip()
            subject_id = request.form.get("subject_id", "").strip()
            assessment_type = request.form.get("assessment_type", "").strip()
            total_marks = request.form.get("total_marks", "").strip()
            duration = request.form.get("duration_minutes", "").strip()
            start_time = request.form.get("start_time", "").strip()
            end_time = request.form.get("end_time", "").strip()
            status = request.form.get("status", "draft").strip()

            if not all([
                title, subject_id, assessment_type,
                total_marks, duration, start_time, end_time
            ]):
                flash("Please fill all required fields.", "error")
                return redirect(url_for("create_assessment"))

            if assessment_type not in ("exam", "assignment", "practical"):
                flash("Invalid assessment type.", "error")
                return redirect(url_for("create_assessment"))

            if status not in ("draft", "published"):
                flash("Invalid assessment status.", "error")
                return redirect(url_for("create_assessment"))

            try:
                subject_id = int(subject_id)
                marks = float(total_marks)
                duration_minutes = int(duration)

                if marks <= 0 or duration_minutes < 0:
                    raise ValueError

                from datetime import datetime

                start_dt = datetime.strptime(start_time, "%Y-%m-%dT%H:%M")
                end_dt = datetime.strptime(end_time, "%Y-%m-%dT%H:%M")

                if end_dt <= start_dt:
                    raise ValueError

            except ValueError:
                flash("Check marks, duration and assessment schedule.", "error")
                return redirect(url_for("create_assessment"))

            # Confirm this subject belongs to the logged-in faculty.
            cursor.execute("""
                SELECT id
                FROM subjects
                WHERE id = %s AND faculty_id = %s
            """, (subject_id, faculty_id))

            if not cursor.fetchone():
                flash("You can only create assessments for your assigned subjects.", "error")
                return redirect(url_for("create_assessment"))

            cursor.execute("""
                INSERT INTO assessments (
                    subject_id,
                    faculty_id,
                    title,
                    description,
                    assessment_type,
                    total_marks,
                    duration_minutes,
                    start_time,
                    end_time,
                    status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (
                subject_id,
                faculty_id,
                title,
                description or None,
                assessment_type,
                marks,
                duration_minutes,
                start_dt,
                end_dt,
                status
            ))

            connection.commit()

            flash("Assessment created successfully!", "success")
            return redirect(url_for("faculty_assessments"))

        return render_template(
            "faculty/create_assessment.html",
            subjects=subjects
        )

    except Exception:
        connection.rollback()
        app.logger.exception("Create assessment error")
        flash("Unable to create assessment. Please check the details.", "error")
        return redirect(url_for("faculty_assessments"))

    finally:
        cursor.close()
        connection.close()


# ---------------- QUESTION MANAGEMENT ----------------

@app.route("/faculty/assessments/<int:assessment_id>/questions",
           methods=["GET", "POST"])
@role_required("faculty")
def manage_questions(assessment_id):

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("faculty_assessments"))

    cursor = connection.cursor(dictionary=True)

    try:
        # Verify assessment belongs to logged-in faculty
        cursor.execute("""
            SELECT a.*, s.subject_name
            FROM assessments a
            JOIN subjects s ON a.subject_id = s.id
            JOIN faculty f ON a.faculty_id = f.id
            WHERE a.id = %s AND f.user_id = %s
        """, (assessment_id, session["user_id"]))

        assessment = cursor.fetchone()

        if not assessment:
            flash("Assessment not found or access denied.", "error")
            return redirect(url_for("faculty_assessments"))

        if request.method == "POST":

            if assessment["status"] != "draft":
                flash("Only draft assessments can be modified.", "error")
                return redirect(
                    url_for("manage_questions", assessment_id=assessment_id)
                )

            question_text = request.form.get("question_text", "").strip()
            question_type = request.form.get("question_type", "").strip()
            marks_value = request.form.get("marks", "").strip()

            if not question_text or question_type not in ("mcq", "descriptive"):
                flash("Enter a valid question and question type.", "error")
                return redirect(
                    url_for("manage_questions", assessment_id=assessment_id)
                )

            try:
                marks = float(marks_value)
                if marks <= 0:
                    raise ValueError
            except (ValueError, TypeError):
                flash("Question marks must be greater than zero.", "error")
                return redirect(
                    url_for("manage_questions", assessment_id=assessment_id)
                )

            # Check existing question marks
            cursor.execute("""
                SELECT COALESCE(SUM(marks), 0) AS used_marks
                FROM questions
                WHERE assessment_id = %s
            """, (assessment_id,))

            used_marks = float(cursor.fetchone()["used_marks"])
            total_marks = float(assessment["total_marks"])

            if used_marks + marks > total_marks:
                flash(
                    f"Marks limit exceeded. Available marks: {total_marks - used_marks}",
                    "error"
                )
                return redirect(
                    url_for("manage_questions", assessment_id=assessment_id)
                )

            options = []
            correct_option = None

            if question_type == "mcq":

                options = [
                    request.form.get("option1", "").strip(),
                    request.form.get("option2", "").strip(),
                    request.form.get("option3", "").strip(),
                    request.form.get("option4", "").strip()
                ]

                correct_option = request.form.get("correct_option", "").strip()

                if not all(options) or correct_option not in ("1", "2", "3", "4"):
                    flash("Enter all four options and select the correct answer.", "error")
                    return redirect(
                        url_for("manage_questions", assessment_id=assessment_id)
                    )

            cursor.execute("""
                INSERT INTO questions
                (assessment_id, question_text, question_type, marks)
                VALUES (%s, %s, %s, %s)
            """, (assessment_id, question_text, question_type, marks))

            question_id = cursor.lastrowid

            if question_type == "mcq":

                for index, option_text in enumerate(options, start=1):

                    is_correct = (str(index) == correct_option)

                    cursor.execute("""
                        INSERT INTO question_options
                        (question_id, option_text, is_correct)
                        VALUES (%s, %s, %s)
                    """, (question_id, option_text, is_correct))

            connection.commit()

            flash("Question added successfully!", "success")

            return redirect(
                url_for("manage_questions", assessment_id=assessment_id)
            )

        # Fetch questions
        cursor.execute("""
            SELECT id, question_text, question_type, marks
            FROM questions
            WHERE assessment_id = %s
            ORDER BY id ASC
        """, (assessment_id,))

        questions = cursor.fetchall()

        # Fetch options for all questions
        for question in questions:

            question["options"] = []

            if question["question_type"] == "mcq":

                cursor.execute("""
                    SELECT option_text, is_correct
                    FROM question_options
                    WHERE question_id = %s
                    ORDER BY id ASC
                """, (question["id"],))

                question["options"] = cursor.fetchall()

        used_marks = sum(float(q["marks"]) for q in questions)

        return render_template(
            "faculty/questions.html",
            assessment=assessment,
            questions=questions,
            used_marks=used_marks,
            remaining_marks=float(assessment["total_marks"]) - used_marks
        )

    except Exception:
        connection.rollback()
        app.logger.exception("Question management error")
        flash("Unable to process question. Please try again.", "error")
        return redirect(url_for("faculty_assessments"))

    finally:
        cursor.close()
        connection.close()

# ADMIN - MANAGE ALL ASSESSMENTS
@app.route("/admin/assessments")
@role_required("admin")
def admin_assessments():
    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("admin_dashboard"))

    cursor = connection.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            a.id,
            a.title,
            a.assessment_type,
            a.total_marks,
            a.duration_minutes,
            a.status,
            s.subject_name,
            u.name AS faculty_name
        FROM assessments a
        JOIN subjects s ON a.subject_id = s.id
        LEFT JOIN faculty f ON a.faculty_id = f.id
        LEFT JOIN users u ON f.user_id = u.id
        ORDER BY a.created_at DESC
    """)

    assessments = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "admin/assessments.html",
        assessments=assessments
    )

# STUDENT DASHBOARD
@app.route("/student")
@role_required("student")
def student_dashboard():
    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("login"))

    cursor = connection.cursor(dictionary=True)

    # Get logged-in student's profile
    cursor.execute("""
        SELECT id, roll_number, semester, section
        FROM students
        WHERE user_id = %s
    """, (session["user_id"],))

    student = cursor.fetchone()

    if not student:
        cursor.close()
        connection.close()
        flash("Student profile not found.", "error")
        return redirect(url_for("logout"))

    # Get student's enrolled subjects
    cursor.execute("""
        SELECT s.id, s.subject_name, s.subject_code
        FROM enrollments e
        JOIN subjects s ON e.subject_id = s.id
        WHERE e.student_id = %s
        ORDER BY s.subject_name
    """, (student["id"],))

    subjects = cursor.fetchall()

    # Get published assessments for enrolled subjects
    cursor.execute("""
        SELECT
            a.id,
            a.title,
            a.assessment_type,
            a.total_marks,
            a.duration_minutes,
            a.start_time,
            a.end_time,
            s.subject_name
        FROM assessments a
        JOIN subjects s ON a.subject_id = s.id
        JOIN enrollments e ON e.subject_id = s.id
        WHERE e.student_id = %s
          AND a.status = 'published'
        ORDER BY a.start_time ASC
    """, (student["id"],))

    assessments = cursor.fetchall()

    cursor.close()
    connection.close()

    return render_template(
        "student/index.html",
        student=student,
        subjects=subjects,
        assessments=assessments
    )

# STUDENT - START EXAM
@app.route("/student/assessment/<int:assessment_id>/start", methods=["POST"])
@role_required("student")
def start_exam(assessment_id):
    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("student_dashboard"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT id FROM students
            WHERE user_id = %s
        """, (session["user_id"],))

        student = cursor.fetchone()

        if not student:
            flash("Student profile not found.", "error")
            return redirect(url_for("student_dashboard"))

        cursor.execute("""
            SELECT a.*
            FROM assessments a
            JOIN enrollments e ON e.subject_id = a.subject_id
            WHERE a.id = %s
              AND e.student_id = %s
              AND a.status = 'published'
              AND a.assessment_type = 'exam'
        """, (assessment_id, student["id"]))

        assessment = cursor.fetchone()

        if not assessment:
            flash("Exam not available for your account.", "error")
            return redirect(url_for("student_dashboard"))

        now = datetime.now()

        if assessment["start_time"] and now < assessment["start_time"]:
            flash("Exam has not started yet.", "error")
            return redirect(url_for("student_dashboard"))

        if assessment["end_time"] and now > assessment["end_time"]:
            flash("Exam time has expired.", "error")
            return redirect(url_for("student_dashboard"))

        cursor.execute("""
            SELECT id, status
            FROM assessment_attempts
            WHERE assessment_id = %s AND student_id = %s
        """, (assessment_id, student["id"]))

        existing_attempt = cursor.fetchone()

        if existing_attempt:
            if existing_attempt["status"] == "in_progress":
                return redirect(url_for(
                    "attempt_exam",
                    attempt_id=existing_attempt["id"]
                ))

            flash("You have already submitted this exam.", "error")
            return redirect(url_for("student_dashboard"))

        cursor.execute("""
            INSERT INTO assessment_attempts
            (assessment_id, student_id, started_at, status)
            VALUES (%s, %s, %s, 'in_progress')
        """, (assessment_id, student["id"], now))

        attempt_id = cursor.lastrowid
        connection.commit()

        return redirect(url_for("attempt_exam", attempt_id=attempt_id))

    except Exception as error:
        connection.rollback()
        print("Start exam error:", error)
        flash("Unable to start exam. Please try again.", "error")
        return redirect(url_for("student_dashboard"))

    finally:
        cursor.close()
        connection.close()


# STUDENT - ATTEMPT EXAM
@app.route("/student/attempt/<int:attempt_id>")
@role_required("student")
def attempt_exam(attempt_id):
    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("student_dashboard"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                aa.id AS attempt_id,
                aa.started_at,
                aa.status,
                a.id AS assessment_id,
                a.title,
                a.total_marks,
                a.duration_minutes,
                a.end_time
            FROM assessment_attempts aa
            JOIN assessments a ON aa.assessment_id = a.id
            JOIN students st ON aa.student_id = st.id
            WHERE aa.id = %s
              AND st.user_id = %s
        """, (attempt_id, session["user_id"]))

        attempt = cursor.fetchone()

        if not attempt:
            flash("Exam attempt not found.", "error")
            return redirect(url_for("student_dashboard"))

        if attempt["status"] != "in_progress":
            flash("This exam attempt is no longer active.", "error")
            return redirect(url_for("student_dashboard"))

        now = datetime.now()
        deadline = attempt["started_at"] + __import__(
            "datetime"
        ).timedelta(minutes=attempt["duration_minutes"])

        if attempt["end_time"] and attempt["end_time"] < deadline:
            deadline = attempt["end_time"]

        if now >= deadline:
            flash("Exam time has expired. Please contact your faculty.", "error")
            return redirect(url_for("student_dashboard"))

        cursor.execute("""
            SELECT id, question_text, question_type, marks
            FROM questions
            WHERE assessment_id = %s
            ORDER BY id
        """, (attempt["assessment_id"],))

        questions = cursor.fetchall()

        for question in questions:
            question["options"] = []

            if question["question_type"] == "mcq":
                cursor.execute("""
                    SELECT id, option_text
                    FROM question_options
                    WHERE question_id = %s
                    ORDER BY id
                """, (question["id"],))

                question["options"] = cursor.fetchall()

        return render_template(
            "student/attempt.html",
            attempt=attempt,
            questions=questions,
            deadline=deadline
        )

    finally:
        cursor.close()
        connection.close()

# FACULTY - PUBLISH ASSESSMENT
@app.route("/faculty/assessments/<int:assessment_id>/publish", methods=["POST"])
@role_required("faculty")
def publish_assessment(assessment_id):
    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("faculty_assessments"))

    cursor = connection.cursor(dictionary=True)

    try:
        # Find logged-in faculty
        cursor.execute("""
            SELECT id
            FROM faculty
            WHERE user_id = %s
        """, (session["user_id"],))

        faculty_member = cursor.fetchone()

        if not faculty_member:
            flash("Faculty profile not found.", "error")
            return redirect(url_for("faculty_dashboard"))

        # Check assessment ownership
        cursor.execute("""
            SELECT id, title, total_marks, status
            FROM assessments
            WHERE id = %s AND faculty_id = %s
        """, (assessment_id, faculty_member["id"]))

        assessment = cursor.fetchone()

        if not assessment:
            flash("Assessment not found or access denied.", "error")
            return redirect(url_for("faculty_assessments"))

        if assessment["status"] != "draft":
            flash("Only draft assessments can be published.", "error")
            return redirect(url_for("faculty_assessments"))

        # Check that questions have been added
        cursor.execute("""
            SELECT COUNT(*) AS question_count,
                   COALESCE(SUM(marks), 0) AS total_question_marks
            FROM questions
            WHERE assessment_id = %s
        """, (assessment_id,))

        question_data = cursor.fetchone()

        if question_data["question_count"] == 0:
            flash("Please add questions before publishing.", "error")
            return redirect(url_for("manage_questions", assessment_id=assessment_id))

        if question_data["total_question_marks"] != assessment["total_marks"]:
            flash(
                "Question marks must equal the assessment's total marks before publishing.",
                "error"
            )
            return redirect(url_for("manage_questions", assessment_id=assessment_id))

        # Publish assessment
        cursor.execute("""
            UPDATE assessments
            SET status = 'published'
            WHERE id = %s AND faculty_id = %s
        """, (assessment_id, faculty_member["id"]))

        connection.commit()

        flash("Assessment published successfully!", "success")
        return redirect(url_for("faculty_assessments"))

    except Exception as error:
        connection.rollback()
        print("Publish assessment error:", error)
        flash("Unable to publish assessment. Please try again.", "error")
        return redirect(url_for("faculty_assessments"))

    finally:
        cursor.close()
        connection.close()


# STUDENT - SUBMIT EXAM
@app.route("/student/attempt/<int:attempt_id>/submit", methods=["POST"])
@role_required("student")
def submit_exam(attempt_id):
    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("student_dashboard"))

    cursor = connection.cursor(dictionary=True)

    try:
        # Verify that this attempt belongs to the logged-in student
        cursor.execute("""
            SELECT
                aa.id,
                aa.assessment_id,
                aa.student_id,
                aa.started_at,
                aa.status,
                a.duration_minutes,
                a.end_time
            FROM assessment_attempts aa
            JOIN assessments a ON aa.assessment_id = a.id
            JOIN students st ON aa.student_id = st.id
            WHERE aa.id = %s AND st.user_id = %s
        """, (attempt_id, session["user_id"]))

        attempt = cursor.fetchone()

        if not attempt:
            flash("Exam attempt not found.", "error")
            return redirect(url_for("student_dashboard"))

        if attempt["status"] != "in_progress":
            flash("This exam has already been submitted.", "error")
            return redirect(url_for("student_dashboard"))

        # Enforce the server-side deadline
        now = datetime.now()
        deadline = attempt["started_at"] + timedelta(
            minutes=attempt["duration_minutes"] or 0
        )

        if attempt["end_time"] and attempt["end_time"] < deadline:
            deadline = attempt["end_time"]

        # Do not accept answers submitted after the deadline
        if now > deadline:
            flash("The exam deadline has passed. Please contact your faculty.", "error")
            return redirect(url_for("student_dashboard"))

        cursor.execute("""
            SELECT id, question_type
            FROM questions
            WHERE assessment_id = %s
            ORDER BY id
        """, (attempt["assessment_id"],))

        questions = cursor.fetchall()

        if not questions:
            flash("This exam has no questions.", "error")
            return redirect(url_for("student_dashboard"))

        total_score = 0
        has_descriptive = False

        for question in questions:
            question_id = question["id"]

            if question["question_type"] == "mcq":
                selected_option = request.form.get(
                    f"answer_{question_id}"
                )

                selected_option_id = None
                awarded_marks = 0

                if selected_option:
                    try:
                        selected_option_id = int(selected_option)
                    except (ValueError, TypeError):
                        raise ValueError("Invalid answer option.")

                    cursor.execute("""
                        SELECT is_correct
                        FROM question_options
                        WHERE id = %s AND question_id = %s
                    """, (selected_option_id, question_id))

                    option = cursor.fetchone()

                    if not option:
                        raise ValueError("Invalid answer option.")

                    if option["is_correct"]:
                        cursor.execute("""
                            SELECT marks
                            FROM questions
                            WHERE id = %s
                        """, (question_id,))

                        question_marks = cursor.fetchone()
                        awarded_marks = question_marks["marks"]
                        total_score += awarded_marks

                cursor.execute("""
                    INSERT INTO student_answers
                    (attempt_id, question_id, selected_option_id,
                     answer_text, awarded_marks)
                    VALUES (%s, %s, %s, NULL, %s)
                """, (
                    attempt_id,
                    question_id,
                    selected_option_id,
                    awarded_marks
                ))

            else:
                has_descriptive = True
                answer_text = request.form.get(
                    f"text_{question_id}", ""
                ).strip()

                cursor.execute("""
                    INSERT INTO student_answers
                    (attempt_id, question_id, selected_option_id,
                     answer_text, awarded_marks)
                    VALUES (%s, %s, NULL, %s, NULL)
                """, (
                    attempt_id,
                    question_id,
                    answer_text
                ))

        final_status = "submitted" if has_descriptive else "evaluated"

        cursor.execute("""
            UPDATE assessment_attempts
            SET submitted_at = %s,
                score = %s,
                status = %s
            WHERE id = %s
        """, (
            now,
            total_score,
            final_status,
            attempt_id
        ))

        connection.commit()

        flash(
            "Exam submitted successfully! Your current MCQ score is "
            + str(total_score) + ".",
            "success"
        )

        return redirect(url_for("student_dashboard"))

    except Exception as error:
        connection.rollback()
        print("Submit exam error:", error)
        flash("Unable to submit exam: " + str(error), "error")
        return redirect(url_for("student_dashboard"))

    finally:
        cursor.close()
        connection.close()


# FACULTY - VIEW SUBMITTED EXAMS FOR EVALUATION
@app.route("/faculty/evaluations")
@role_required("faculty")
def faculty_evaluations():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("faculty_dashboard"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                aa.id AS attempt_id,
                aa.submitted_at,
                aa.score,
                aa.status,
                st.roll_number,
                u.name AS student_name,
                a.title AS assessment_title,
                a.total_marks,
                s.subject_name
            FROM assessment_attempts aa
            JOIN assessments a ON aa.assessment_id = a.id
            JOIN subjects s ON a.subject_id = s.id
            JOIN faculty f ON a.faculty_id = f.id
            JOIN students st ON aa.student_id = st.id
            JOIN users u ON st.user_id = u.id
            WHERE f.user_id = %s
              AND aa.status IN ('submitted', 'evaluated')
            ORDER BY aa.submitted_at DESC
        """, (session["user_id"],))

        attempts = cursor.fetchall()

        return render_template(
            "faculty/evaluations.html",
            attempts=attempts
        )

    finally:
        cursor.close()
        connection.close()


# FACULTY - EVALUATE STUDENT ANSWERS
@app.route("/faculty/evaluations/<int:attempt_id>", methods=["GET", "POST"])
@role_required("faculty")
def evaluate_attempt(attempt_id):
    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("faculty_evaluations"))

    cursor = connection.cursor(dictionary=True)

    try:
        # Verify faculty owns this assessment
        cursor.execute("""
            SELECT
                aa.id AS attempt_id,
                aa.status,
                aa.score,
                a.title,
                a.total_marks,
                st.roll_number,
                u.name AS student_name,
                f.id AS faculty_id
            FROM assessment_attempts aa
            JOIN assessments a ON aa.assessment_id = a.id
            JOIN faculty f ON a.faculty_id = f.id
            JOIN students st ON aa.student_id = st.id
            JOIN users u ON st.user_id = u.id
            WHERE aa.id = %s
              AND f.user_id = %s
              AND aa.status IN ('submitted', 'evaluated')
        """, (attempt_id, session["user_id"]))

        attempt = cursor.fetchone()

        if not attempt:
            flash("Attempt not found or access denied.", "error")
            return redirect(url_for("faculty_evaluations"))

        if request.method == "POST":
            cursor.execute("""
                SELECT
                    sa.id AS answer_id,
                    q.id AS question_id,
                    q.marks
                FROM student_answers sa
                JOIN questions q ON sa.question_id = q.id
                WHERE sa.attempt_id = %s
                  AND q.question_type = 'descriptive'
            """, (attempt_id,))

            descriptive_answers = cursor.fetchall()

            for answer in descriptive_answers:
                marks_value = request.form.get(
                    f"marks_{answer['answer_id']}", ""
                ).strip()

                feedback = request.form.get(
                    f"feedback_{answer['answer_id']}", ""
                ).strip()

                try:
                    awarded_marks = float(marks_value)
                except (ValueError, TypeError):
                    raise ValueError("Enter valid marks for every descriptive answer.")

                if awarded_marks < 0 or awarded_marks > float(answer["marks"]):
                    raise ValueError(
                        f"Marks must be between 0 and {answer['marks']}."
                    )

                cursor.execute("""
                    UPDATE student_answers
                    SET awarded_marks = %s,
                        feedback = %s
                    WHERE id = %s AND attempt_id = %s
                """, (
                    awarded_marks,
                    feedback,
                    answer["answer_id"],
                    attempt_id
                ))

            # Calculate final score from all MCQ and descriptive answers
            cursor.execute("""
                SELECT
                    COUNT(*) AS total_answers,
                    COUNT(awarded_marks) AS marked_answers,
                    COALESCE(SUM(awarded_marks), 0) AS final_score
                FROM student_answers
                WHERE attempt_id = %s
            """, (attempt_id,))

            score_data = cursor.fetchone()

            if score_data["total_answers"] != score_data["marked_answers"]:
                raise ValueError("Some answers are still awaiting evaluation.")

            cursor.execute("""
                UPDATE assessment_attempts
                SET score = %s,
                    status = 'evaluated'
                WHERE id = %s
            """, (score_data["final_score"], attempt_id))

            connection.commit()

            flash("Evaluation saved! Final result generated.", "success")
            return redirect(url_for("faculty_evaluations"))

        # Load all answers and question details
        cursor.execute("""
            SELECT
                sa.id AS answer_id,
                sa.answer_text,
                sa.awarded_marks,
                sa.feedback,
                q.question_text,
                q.question_type,
                q.marks
            FROM student_answers sa
            JOIN questions q ON sa.question_id = q.id
            WHERE sa.attempt_id = %s
            ORDER BY q.id
        """, (attempt_id,))

        answers = cursor.fetchall()

        return render_template(
            "faculty/evaluate_attempt.html",
            attempt=attempt,
            answers=answers
        )

    except Exception as error:
        connection.rollback()
        print("Evaluation error:", error)
        flash(str(error), "error")
        return redirect(url_for(
            "evaluate_attempt",
            attempt_id=attempt_id
        ))

    finally:
        cursor.close()
        connection.close()

# STUDENT - VIEW RESULTS
@app.route("/student/results")
@role_required("student")
def student_results():
    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("student_dashboard"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT id
            FROM students
            WHERE user_id = %s
        """, (session["user_id"],))

        student = cursor.fetchone()

        if not student:
            flash("Student profile not found.", "error")
            return redirect(url_for("student_dashboard"))

        cursor.execute("""
            SELECT
                aa.id AS attempt_id,
                aa.score,
                aa.submitted_at,
                a.title,
                a.total_marks,
                s.subject_name
            FROM assessment_attempts aa
            JOIN assessments a ON aa.assessment_id = a.id
            JOIN subjects s ON a.subject_id = s.id
            WHERE aa.student_id = %s
              AND aa.status = 'evaluated'
            ORDER BY aa.submitted_at DESC
        """, (student["id"],))

        results = cursor.fetchall()

        for result in results:
            total_marks = float(result["total_marks"] or 0)
            score = float(result["score"] or 0)

            result["percentage"] = (
                round((score / total_marks) * 100, 2)
                if total_marks > 0 else 0
            )

            cursor.execute("""
                SELECT
                    q.question_text,
                    q.question_type,
                    q.marks AS maximum_marks,
                    sa.awarded_marks,
                    sa.answer_text,
                    sa.feedback,
                    selected.option_text AS selected_option
                FROM student_answers sa
                JOIN questions q ON sa.question_id = q.id
                LEFT JOIN question_options selected
                    ON sa.selected_option_id = selected.id
                WHERE sa.attempt_id = %s
                ORDER BY q.id
            """, (result["attempt_id"],))

            result["answers"] = cursor.fetchall()

        return render_template(
            "student/results.html",
            results=results
        )

    finally:
        cursor.close()
        connection.close()

# STUDENT - PERFORMANCE ANALYTICS
@app.route("/student/analytics")
@role_required("student")
def student_analytics():

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("student_dashboard"))

    cursor = connection.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT id
            FROM students
            WHERE user_id = %s
        """, (session["user_id"],))

        student = cursor.fetchone()

        if not student:
            flash("Student profile not found.", "error")
            return redirect(url_for("student_dashboard"))

        cursor.execute("""
            SELECT
                s.subject_name,
                COUNT(aa.id) AS total_exams,
                SUM(aa.score) AS obtained_marks,
                SUM(a.total_marks) AS maximum_marks
            FROM assessment_attempts aa
            JOIN assessments a ON aa.assessment_id = a.id
            JOIN subjects s ON a.subject_id = s.id
            WHERE aa.student_id = %s
              AND aa.status = 'evaluated'
            GROUP BY s.id, s.subject_name
            ORDER BY s.subject_name
        """, (student["id"],))

        subject_data = cursor.fetchall()

        total_exams = sum(
            row["total_exams"] for row in subject_data
        )

        obtained_marks = sum(
            float(row["obtained_marks"] or 0)
            for row in subject_data
        )

        maximum_marks = sum(
            float(row["maximum_marks"] or 0)
            for row in subject_data
        )

        overall_percentage = (
            round((obtained_marks / maximum_marks) * 100, 2)
            if maximum_marks > 0 else 0
        )

        subject_labels = []
        subject_percentages = []

        for row in subject_data:
            maximum = float(row["maximum_marks"] or 0)
            obtained = float(row["obtained_marks"] or 0)

            percentage = (
                round((obtained / maximum) * 100, 2)
                if maximum > 0 else 0
            )

            row["percentage"] = percentage

            subject_labels.append(row["subject_name"])
            subject_percentages.append(percentage)

        best_subject = (
            max(subject_data, key=lambda x: x["percentage"])
            if subject_data else None
        )

        return render_template(
            "student/analytics.html",
            subject_data=subject_data,
            subject_labels=subject_labels,
            subject_percentages=subject_percentages,
            total_exams=total_exams,
            overall_percentage=overall_percentage,
            best_subject=best_subject
        )

    finally:
        cursor.close()
        connection.close()


# STUDENT - DOWNLOAD RESULT PDF
@app.route("/student/results/<int:attempt_id>/pdf")
@role_required("student")
def student_result_pdf(attempt_id):

    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("student_results"))

    cursor = connection.cursor(dictionary=True)

    try:
        # Verify result belongs to logged-in student
        cursor.execute("""
            SELECT
                aa.id AS attempt_id,
                aa.score,
                aa.submitted_at,
                aa.status,
                a.title,
                a.total_marks,
                s.subject_name,
                st.roll_number,
                u.name AS student_name,
                u.email
            FROM assessment_attempts aa
            JOIN assessments a ON aa.assessment_id = a.id
            JOIN subjects s ON a.subject_id = s.id
            JOIN students st ON aa.student_id = st.id
            JOIN users u ON st.user_id = u.id
            WHERE aa.id = %s
              AND st.user_id = %s
              AND aa.status = 'evaluated'
        """, (attempt_id, session["user_id"]))

        result = cursor.fetchone()

        if not result:
            flash("Evaluated result not found.", "error")
            return redirect(url_for("student_results"))

        cursor.execute("""
            SELECT
                q.question_text,
                q.question_type,
                q.marks,
                sa.awarded_marks,
                sa.feedback
            FROM student_answers sa
            JOIN questions q ON sa.question_id = q.id
            WHERE sa.attempt_id = %s
            ORDER BY q.id
        """, (attempt_id,))

        answers = cursor.fetchall()

        total_marks = float(result["total_marks"] or 0)
        obtained_marks = float(result["score"] or 0)

        percentage = (
            round((obtained_marks / total_marks) * 100, 2)
            if total_marks > 0 else 0
        )

        # Create PDF in memory
        pdf_buffer = BytesIO()

        document = SimpleDocTemplate(
            pdf_buffer,
            pagesize=A4,
            rightMargin=40,
            leftMargin=40,
            topMargin=40,
            bottomMargin=40
        )

        styles = getSampleStyleSheet()
        story = []

        story.append(Paragraph(
            "<b>AssessPro - Examination Result Report</b>",
            styles["Title"]
        ))

        story.append(Spacer(1, 20))

        student_data = [
            ["Student Name", result["student_name"]],
            ["Roll Number", result["roll_number"]],
            ["Email", result["email"]],
            ["Assessment", result["title"]],
            ["Subject", result["subject_name"]],
            ["Total Marks", str(total_marks)],
            ["Obtained Marks", str(obtained_marks)],
            ["Percentage", str(percentage) + "%"],
            ["Result Status", "Evaluated"]
        ]

        student_table = Table(
            student_data,
            colWidths=[140, 350]
        )

        student_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EEF2FF")),
            ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#1E293B")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("PADDING", (0, 0), (-1, -1), 9),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("VALIGN", (0, 0), (-1, -1), "TOP")
        ]))

        story.append(student_table)
        story.append(Spacer(1, 25))

        story.append(Paragraph(
            "<b>Question-wise Evaluation</b>",
            styles["Heading2"]
        ))

        story.append(Spacer(1, 10))

        answer_data = [
            ["Question", "Type", "Marks", "Feedback"]
        ]

        for index, answer in enumerate(answers, start=1):
            question_text = escape(str(answer["question_text"] or ""))
            feedback = escape(str(answer["feedback"] or "-"))

            answer_data.append([
                Paragraph(
                    f"Q{index}. {question_text}",
                    styles["BodyText"]
                ),
                str(answer["question_type"]).capitalize(),
                f'{answer["awarded_marks"] if answer["awarded_marks"] is not None else 0} / {answer["marks"]}',
                Paragraph(feedback, styles["BodyText"])
            ])

        answer_table = Table(
            answer_data,
            colWidths=[210, 65, 75, 140],
            repeatRows=1
        )

        answer_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4338CA")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("PADDING", (0, 0), (-1, -1), 7),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")
        ]))

        story.append(answer_table)
        story.append(Spacer(1, 25))

        story.append(Paragraph(
            "Generated by AssessPro Student Assessment Management System.",
            styles["Italic"]
        ))

        document.build(story)

        pdf_buffer.seek(0)

        return send_file(
            pdf_buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"AssessPro_Result_{attempt_id}.pdf"
        )

    except Exception as error:
        print("PDF generation error:", error)
        flash("Unable to generate result PDF.", "error")
        return redirect(url_for("student_results"))

    finally:
        cursor.close()
        connection.close()

@app.route("/admin/enrollments", methods=["GET", "POST"])
@role_required("admin")
def manage_enrollments():
    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("admin_dashboard"))

    cursor = connection.cursor(dictionary=True)

    try:
        if request.method == "POST":
            student_id = request.form.get("student_id", type=int)
            subject_id = request.form.get("subject_id", type=int)

            if not student_id or not subject_id:
                flash("Please select both student and subject.", "error")
            else:
                cursor.execute(
                    "SELECT id FROM students WHERE id = %s",
                    (student_id,)
                )
                student = cursor.fetchone()

                cursor.execute(
                    "SELECT id FROM subjects WHERE id = %s",
                    (subject_id,)
                )
                subject = cursor.fetchone()

                if not student or not subject:
                    flash("Invalid student or subject.", "error")
                else:
                    try:
                        cursor.execute("""
                            INSERT INTO enrollments (student_id, subject_id)
                            VALUES (%s, %s)
                        """, (student_id, subject_id))

                        connection.commit()
                        flash("Student enrolled successfully!", "success")

                    except Exception:
                        connection.rollback()
                        flash(
                            "Enrollment already exists or could not be added.",
                            "error"
                        )

            return redirect(url_for("manage_enrollments"))

        cursor.execute("""
            SELECT s.id, s.roll_number, u.name, u.email
            FROM students s
            JOIN users u ON s.user_id = u.id
            ORDER BY u.name
        """)
        students = cursor.fetchall()

        cursor.execute("""
            SELECT sub.id, sub.subject_name, sub.subject_code,
                   c.course_name
            FROM subjects sub
            JOIN courses c ON sub.course_id = c.id
            ORDER BY sub.subject_name
        """)
        subjects = cursor.fetchall()

        cursor.execute("""
            SELECT e.id, u.name AS student_name,
                   s.roll_number, sub.subject_name,
                   sub.subject_code, c.course_name
            FROM enrollments e
            JOIN students s ON e.student_id = s.id
            JOIN users u ON s.user_id = u.id
            JOIN subjects sub ON e.subject_id = sub.id
            JOIN courses c ON sub.course_id = c.id
            ORDER BY u.name
        """)
        enrollments = cursor.fetchall()

        return render_template(
            "admin/enrollments.html",
            students=students,
            subjects=subjects,
            enrollments=enrollments
        )

    finally:
        cursor.close()
        connection.close()


@app.route("/admin/enrollments/delete/<int:enrollment_id>", methods=["POST"])
@role_required("admin")
def delete_enrollment(enrollment_id):
    connection = get_db_connection()

    if connection is None:
        flash("Database connection failed.", "error")
        return redirect(url_for("manage_enrollments"))

    cursor = connection.cursor()

    try:
        cursor.execute(
            "DELETE FROM enrollments WHERE id = %s",
            (enrollment_id,)
        )
        connection.commit()

        if cursor.rowcount:
            flash("Enrollment removed successfully!", "success")
        else:
            flash("Enrollment not found.", "error")

    finally:
        cursor.close()
        connection.close()

    return redirect(url_for("manage_enrollments"))


# ---------------- LOGOUT ----------------

@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    flash("You have been logged out successfully.", "success")

    return redirect(url_for("login"))


# ---------------- RUN APPLICATION ----------------

if __name__ == "__main__":
    app.run(debug=True)
