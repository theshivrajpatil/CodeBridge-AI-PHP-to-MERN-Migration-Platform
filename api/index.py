import os, sys
from urllib.parse import parse_qsl, urlencode

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app.main import app as _fastapi_app

class _RestoreOriginalPath:
    def __init__(self, app):
        self.app = app
    async def __call__(self, scope, receive, send):
        if scope.get("type") in ("http", "websocket"):
            pairs = parse_qsl(scope.get("query_string", b"").decode(), keep_blank_values=True)
            original = next((v for k, v in pairs if k == "__path"), None)
            if original is not None:
                scope = dict(scope)
                scope["path"] = original if original.startswith("/") else "/" + original
                scope["raw_path"] = scope["path"].encode()
                scope["query_string"] = urlencode([(k, v) for k, v in pairs if k != "__path"]).encode()
        await self.app(scope, receive, send)

app = _RestoreOriginalPath(_fastapi_app)