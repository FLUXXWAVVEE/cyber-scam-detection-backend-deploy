import argparse
import sys
import getpass
import uuid
from datetime import datetime, timezone

from app.db.session import SessionLocal
from app.repositories.sqlalchemy import SQLAlchemyUserRepository
from app.services.auth import hash_password
from app.db.models.user import User

def main():
    parser = argparse.ArgumentParser(description="Create or promote a user to administrator securely.")
    parser.add_argument("--email", required=True, help="Email address of the admin account")
    args = parser.parse_args()

    email = args.email.strip().lower()

    db = SessionLocal()
    user_repo = SQLAlchemyUserRepository(db)

    try:
        user = user_repo.get_by_email(email)
        if user:
            if user.role == "admin":
                print(f"User with email '{email}' is already an admin.")
                sys.exit(0)

            confirm = input(f"User '{email}' already exists with role '{user.role}'. Promote to admin? [y/N]: ").strip().lower()
            if confirm not in ("y", "yes"):
                print("Promotion cancelled.")
                sys.exit(0)

            # Promote only without changing password
            user.role = "admin"
            user_repo.update(user)
            print(f"Successfully promoted user '{email}' to administrator.")
            sys.exit(0)

        # Prompt for password securely
        while True:
            password = getpass.getpass("Password: ")
            if len(password) < 8:
                print("Error: Password must be at least 8 characters long.")
                continue

            confirm_password = getpass.getpass("Confirm password: ")
            if password != confirm_password:
                print("Error: Passwords do not match.")
                continue
            break

        # Generate hash and insert administrator record
        password_hash = hash_password(password)
        new_admin = User(
            id=uuid.uuid4(),
            email=email,
            password_hash=password_hash,
            full_name="System Administrator",
            role="admin",
            is_active=True,
            is_verified=True,
            created_at=datetime.now(timezone.utc)
        )
        db.add(new_admin)
        db.commit()
        print(f"Successfully created a new administrator account for '{email}'.")
        
    except Exception as e:
        print(f"Error executing command: {str(e)}")
        sys.exit(1)
    finally:
        db.close()

if __name__ == "__main__":
    main()
