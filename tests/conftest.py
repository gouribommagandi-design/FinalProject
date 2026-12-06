import os, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["ENTERPRISE_SHIELD_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")   # used only when DB_TYPE / DATABASE_URL are not set
