import sys, warnings; warnings.filterwarnings("ignore")
from fastapi.testclient import TestClient
from wiguard.api import create_app
c = TestClient(create_app(state_path=sys.argv[1]))
try:
    with c.websocket_connect("/api/live?after_id=99999999999999999999") as ws:
        print(ws.receive_json())
except Exception as e:
    print("WS after_id=1e20:", type(e).__name__, str(e)[:120])
# DB recreated (rm state.db + new replay) while dashboard polls with an old after_id
r = c.get("/api/timeline?after_id=500"); print("timeline after_id=500 on a fresh DB with", len(c.get('/api/timeline').json()), "entries ->", r.json())
r = c.get("/api/health", headers={"Host": "attacker.example"}); print("Host: attacker.example ->", r.status_code)
r = TestClient(create_app(state_path="/nonexistent/dir/wiguard.db")).get("/api/health"); print("health for missing DB:", r.status_code, r.json())
