# Pytest bootstrap: make every test run safe by default.
# - APP_ENV=test activates the guard in app/database/connection.py
# - tests always use a separate database, never the production one
#   (override the name with CLOUDGUARD_TEST_DATABASE; it must contain "test")
import os

os.environ["APP_ENV"] = "test"
os.environ["DATABASE_NAME"] = os.environ.get(
    "CLOUDGUARD_TEST_DATABASE", "cloudguardai_test"
)

# Pre-import app.database.connection with the test-database pymongo client so that
# test files with offline import guards do not poison sys.modules["app.database.connection"]
# with MagicMock for subsequent integration suites.
try:
    import app.database.connection
except Exception:
    pass
