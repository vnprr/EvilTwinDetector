"""Sensor killed (SIGKILL/OOM/power loss) mid-transaction -> hot journal -> read-only API breaks."""
import os, signal, subprocess, sys, time, warnings
warnings.filterwarnings("ignore")
from pathlib import Path
db = Path(sys.argv[1])
for p in (db, Path(str(db) + "-journal")): p.unlink(missing_ok=True)
from wiguard.runtime import StateWriter
w = StateWriter.open(db); w.set_status({"mode": "live", "observed_at": time.time()}); w.close()
child = subprocess.Popen([sys.executable, "-c", f"""
import time
from wiguard.runtime.database import connect
c = connect({str(db)!r})
c.execute("PRAGMA cache_size=10")
c.execute("BEGIN")
for i in range(20000):
    c.execute("INSERT INTO timeline (observed_at, kind, message, details) VALUES (?, 'x', ?, '{{}}')", (i, 'm'*200))
print('in transaction', flush=True)
time.sleep(60)
"""], stdout=subprocess.PIPE, text=True)
print(child.stdout.readline().strip())
os.kill(child.pid, signal.SIGKILL); child.wait()
print("journal left behind:", Path(str(db) + "-journal").exists())
from fastapi.testclient import TestClient
from wiguard.api import create_app
c = TestClient(create_app(state_path=db), raise_server_exceptions=False)
for url in ("/api/health", "/api/sensor", "/api/alerts"):
    r = c.get(url); print(url, r.status_code, r.text[:80])
from wiguard.runtime import StateReader
try:
    StateReader.open(db).stats()
except Exception as e:
    print("StateReader.open:", type(e).__name__, e)
