"""_create_schema is not atomic: executescript() autocommits each CREATE before schema_version is set."""
import sys, warnings; warnings.filterwarnings("ignore")
from pathlib import Path
from wiguard.runtime import StateWriter, StoreError
from wiguard.runtime.database import Database
db = Path(sys.argv[1]); db.unlink(missing_ok=True)
orig = Database._set_meta
def boom(self, key, value):
    if key == "schema_version": raise KeyboardInterrupt("Ctrl+C / kill right after the tables were created")
    return orig(self, key, value)
Database._set_meta = boom
try: StateWriter.open(db)
except KeyboardInterrupt as e: print("interrupted:", e)
Database._set_meta = orig
try:
    StateWriter.open(db); print("reopen ok")
except StoreError as e:
    print("reopen ->", e)
