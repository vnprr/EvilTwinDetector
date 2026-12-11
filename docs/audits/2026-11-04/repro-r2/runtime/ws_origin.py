import sys, warnings; warnings.filterwarnings("ignore")
from fastapi.testclient import TestClient
from wiguard.api import create_app
c = TestClient(create_app(state_path=sys.argv[1]))
# CORS on plain GET: evil origin gets no ACAO header
r = c.get("/api/alerts", headers={"Origin": "http://evil.example"})
print("GET /api/alerts from evil origin: status", r.status_code, "ACAO:", r.headers.get("access-control-allow-origin"))
with c.websocket_connect("/api/live", headers={"Origin": "http://evil.example", "Host": "127.0.0.1:8765"}) as ws:
    rows = ws.receive_json()
    print("WS from Origin http://evil.example accepted; received", len(rows), "timeline rows; first:", rows[0]["message"][:90])
