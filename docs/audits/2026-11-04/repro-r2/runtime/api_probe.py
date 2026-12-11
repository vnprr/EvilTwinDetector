import sys
from pathlib import Path
from fastapi.testclient import TestClient
from wiguard.api import create_app
db = Path(sys.argv[1])
c = TestClient(create_app(state_path=db), raise_server_exceptions=False)
for url in sys.argv[2:]:
    r = c.get(url)
    print(url, "->", r.status_code, r.headers.get("content-type"), r.text[:300].replace("\n","\\n"))
