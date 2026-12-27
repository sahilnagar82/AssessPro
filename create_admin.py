
from getpass import getpass
from werkzeug.security import generate_password_hash
from config import get_db_connection

print("=== AssessPro Admin Setup ===")

name = input("Admin name: ").strip()
email = input("Admin email: ").strip().lower()
password = getpass("Create admin password (minimum 8 characters): ")

if not name or not email or len(password) < 8:
    print("Please enter valid details. Password must be at least 8 characters.")
    raise SystemExit

connection = get_db_connection()

if connection is None:
    print("Database connection failed.")
    raise SystemExit

cursor = connection.cursor()

try:
    cursor.execute("SELECT id FROM users WHERE email = %s", (email,))

    if cursor.fetchone():
        print("This email is already registered.")
    else:
        password_hash = generate_password_hash(password)

        cursor.execute(
            """
            INSERT INTO users (name, email, password_hash, role)
            VALUES (%s, %s, %s, 'admin')
            """,
            (name, email, password_hash)
        )

        connection.commit()
        print("Admin account created successfully!")

except Exception as error:
    connection.rollback()
    print("Error:", error)

finally:
    cursor.close()
    connection.close()
