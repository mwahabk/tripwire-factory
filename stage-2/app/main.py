"""HTTP front: a threaded server speaking HTTP/1.1 with keep-alive. Start with `python -m app.main`."""
import json
import os
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .service import MAX_BODY, Page, Service, data_dir


class Handler(BaseHTTPRequestHandler):
    """Reads a request, asks the service, writes the answer."""
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    service = None

    def log_message(self, *_):
        """No access log."""

    def _serve(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self.close_connection = True
            self._send(422, {"error": {"code": "validation_failed",
                                       "message": "bad Content-Length"}})
            return
        raw = self.rfile.read(length) if length else b""
        try:
            status, body = self.service.handle(self.command, self.path, self.headers, raw)
        except Exception:  # pylint: disable=broad-except
            traceback.print_exc(file=sys.stderr)
            status, body = 500, {"error": {"code": "internal_error", "message": "internal error"}}
        self._send(status, body)

    def _send(self, status, body):
        kind = "application/json"
        if isinstance(body, Page):
            data, kind = body.html.encode("utf-8"), "text/html; charset=utf-8"
        else:
            data = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _serve


class Server(ThreadingHTTPServer):
    """Many connections at once."""
    daemon_threads = True
    request_queue_size = 512
    allow_reuse_address = True


def main():
    """Replay the journal, then listen on $PORT."""
    service = Service(data_dir())
    service.start()
    Handler.service = service
    port = int(os.environ.get("PORT", "8080"))
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
