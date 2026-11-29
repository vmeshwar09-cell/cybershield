from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

FRONTEND = Path(__file__).resolve().parent.parent / "frontend"
API = "http://127.0.0.1:8000"


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(FRONTEND), **kwargs)

    def _proxy_api(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        request = Request(
            API + self.path,
            data=body if body else None,
            headers={
                key: value
                for key, value in self.headers.items()
                if key.lower() in ("content-type", "accept", "content-length")
            },
            method=self.command,
        )
        try:
            response = urlopen(request, timeout=60)
            status, data = response.status, response.read()
            content_type = response.headers.get("Content-Type", "application/json")
        except HTTPError as error:
            status, data = error.code, error.read()
            content_type = error.headers.get("Content-Type", "application/json")
        except URLError:
            self.send_error(502, "Local API is unavailable")
            return
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/alerts", "/health"):
            self._proxy_api()
            return
        if path in ("/", "/index.html"):
            data = (FRONTEND / "index.html").read_bytes()
            data = data.replace(
                b'const API = `http://${window.location.hostname}:8000`;',
                b'const API = "";',
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        super().do_GET()

    def do_POST(self):
        if self.path.split("?", 1)[0] in ("/analyze", "/malware/analyze"):
            self._proxy_api()
            return
        self.send_error(404)


ThreadingHTTPServer(("127.0.0.1", 5174), Handler).serve_forever()
