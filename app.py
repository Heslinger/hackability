#!/usr/bin/env python3
"""Python-served version of the Rendering Engine Hackability Probe."""

from __future__ import annotations

import argparse
import mimetypes
import posixpath
import re
import sqlite3
import time
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qs, unquote, urlsplit


ROOT = Path(__file__).resolve().parent
DEFAULT_DATABASE = ROOT / "inspector" / "data" / "inspectorLogger.db"


class InspectorLogger:
    """SQLite-backed storage compatible with the original PHP inspector."""

    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path

    def connect(self) -> sqlite3.Connection:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.database_path)
        conn.row_factory = sqlite3.Row
        return conn

    def init(self) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS inspection_log (
                    ID INTEGER PRIMARY KEY AUTOINCREMENT,
                    object_name TEXT,
                    user_agent TEXT,
                    html TEXT,
                    ip VARCHAR(50),
                    date_of_request DATETIME
                )
                """
            )

    def save(self, obj_name: str, html: str, user_agent: str, ip: str) -> None:
        if not obj_name or not html:
            raise ValueError("Object name or html not supplied")

        with self.connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS count FROM inspection_log WHERE ip = ?", (ip,)
            ).fetchone()
            if row["count"] == 0:
                conn.execute(
                    """
                    INSERT INTO inspection_log
                        (object_name, user_agent, html, ip, date_of_request)
                    VALUES (?, ?, ?, ?, DATETIME('now','localtime'))
                    """,
                    (obj_name, user_agent, html, ip),
                )
            else:
                conn.execute(
                    """
                    UPDATE inspection_log
                    SET object_name = ?,
                        user_agent = ?,
                        html = ?,
                        date_of_request = DATETIME('now','localtime')
                    WHERE ip = ?
                    """,
                    (obj_name, user_agent, html, ip),
                )

    def entries(self) -> Iterable[sqlite3.Row]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM inspection_log ORDER BY date_of_request DESC"
            ).fetchall()
        return rows

    def html_for_id(self, record_id: int) -> str | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT html FROM inspection_log WHERE ID = ? LIMIT 100", (record_id,)
            ).fetchone()
        if row is None:
            return None
        return str(row["html"])


class HackabilityHandler(BaseHTTPRequestHandler):
    server_version = "HackabilityPython/1.0"
    SUPPORTED_METHODS = (
        "GET",
        "HEAD",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "OPTIONS",
        "TRACE",
        "CONNECT",
    )
    BODYLESS_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE", "CONNECT"}
    SAVE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self.handle_request()

    def do_HEAD(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self.handle_request(send_body=False)

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self.handle_request()

    def do_PUT(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self.handle_request()

    def do_PATCH(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self.handle_request()

    def do_DELETE(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self.handle_request()

    def do_TRACE(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self.handle_request()

    def do_CONNECT(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self.handle_request()

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self.handle_request
        raise AttributeError(name)

    def do_OPTIONS(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urlsplit(self.path)
        path = self.normalized_path(parsed.path)
        if not self.route_exists(path):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Allow", ", ".join(self.SUPPORTED_METHODS))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def handle_request(self, *, send_body: bool = True) -> None:
        parsed = urlsplit(self.path)
        path = self.normalized_path(parsed.path)
        params = self.request_params(parsed.query)
        self._send_response_body = send_body

        if path == "/inspector/save.php":
            if self.command in self.BODYLESS_METHODS:
                self.method_not_allowed(", ".join(sorted(self.SAVE_METHODS)))
                return
            self.save_inspector_result(params)
        elif path in {"/", "/index.php"}:
            self.render_probe(path, params)
        elif path in {"/inspector", "/inspector/", "/inspector/index.php"}:
            self.render_inspector_index("/inspector/index.php")
        elif path == "/inspector/display.php":
            self.render_inspector_display(path, params)
        elif path == "/tests/redirect.php":
            self.render_redirect(params)
        else:
            self.serve_static(path)

    def request_params(self, query: str) -> dict[str, list[str]]:
        params = parse_qs(query, keep_blank_values=True)
        if self.command in self.BODYLESS_METHODS:
            return params

        length = int(self.headers.get("Content-Length", "0") or 0)
        if not length:
            return params

        body = self.rfile.read(length).decode("utf-8", errors="replace")
        for key, values in parse_qs(body, keep_blank_values=True).items():
            params[key] = values
        return params

    def save_inspector_result(self, fields: dict[str, list[str]]) -> None:
        obj_name = fields.get("objName", [""])[0]
        html = fields.get("html", [""])[0]

        try:
            self.logger.save(
                obj_name=obj_name,
                html=html,
                user_agent=self.headers.get("User-Agent", ""),
                ip=self.client_address[0],
            )
        except ValueError as exc:
            self.send_text(str(exc), status=HTTPStatus.BAD_REQUEST)
            return

        self.send_text("")

    def method_not_allowed(self, allow: str) -> None:
        self.send_text(
            "Method not allowed",
            status=HTTPStatus.METHOD_NOT_ALLOWED,
            extra_headers={"Allow": allow},
        )

    @property
    def logger(self) -> InspectorLogger:
        return InspectorLogger(self.server.database_path)  # type: ignore[attr-defined]

    @staticmethod
    def normalized_path(path: str) -> str:
        normalized = posixpath.normpath("/" + unquote(path).lstrip("/"))
        if path.endswith("/") and normalized != "/":
            normalized += "/"
        return normalized

    def route_exists(self, path: str) -> bool:
        if path in {
            "/",
            "/index.php",
            "/inspector",
            "/inspector/",
            "/inspector/index.php",
            "/inspector/display.php",
            "/inspector/save.php",
            "/tests/redirect.php",
        }:
            return True

        relative = path.lstrip("/")
        if not self.is_allowed_static_path(relative):
            return False
        file_path = (ROOT / relative).resolve()
        try:
            file_path.relative_to(ROOT)
        except ValueError:
            return False
        return file_path.is_file()

    def current_base_url(self, path: str) -> str:
        directory = path if path.endswith("/") else posixpath.dirname(path) + "/"
        if directory == "//":
            directory = "/"
        return f"{self.request_scheme()}://{self.request_host()}{directory}"

    def request_scheme(self) -> str:
        forwarded_proto = self.headers.get("X-Forwarded-Proto", "").split(",", 1)[0]
        if forwarded_proto in {"http", "https"}:
            return forwarded_proto
        forwarded = self.headers.get("Forwarded", "")
        if "proto=https" in forwarded.lower():
            return "https"
        if self.server.server_port == 443:  # type: ignore[attr-defined]
            return "https"
        return "http"

    def request_host(self) -> str:
        host = self.headers.get("Host")
        if host:
            return host
        return f"{self.server.server_name}:{self.server.server_port}"  # type: ignore[attr-defined]

    def render_probe(self, path: str, params: dict[str, list[str]]) -> None:
        blind = self.int_param(params, "blind", 0)
        exploits = self.int_param(params, "exploits", 1)
        log_exploits = self.int_param(params, "logExploits", 1)
        html = (ROOT / "index.php").read_text(encoding="utf-8")
        html = self.strip_initial_php(html)
        html = html.replace(
            "<?php echo htmlentities(getUrl(), ENT_QUOTES)?>",
            escape(self.current_base_url(path), quote=True),
        )
        html = html.replace(
            "<?php echo htmlentities($_SERVER['HTTP_HOST'], ENT_QUOTES)?>",
            escape(self.request_host(), quote=True),
        )
        html = html.replace("<?php echo time();?>", str(int(time.time())))
        html = self.replace_probe_conditionals(html, blind, exploits, log_exploits)
        self.ensure_no_php(html, "index.php")
        self.send_text(html, content_type="text/html; charset=UTF-8")

    def replace_probe_conditionals(
        self, html: str, blind: int, exploits: int, log_exploits: int
    ) -> str:
        xhr_logging = (
            "Hackability.makeRequest(type+'&contents='+encodeURIComponent(req.responseText));"
            if log_exploits
            else "Hackability.makeRequest(type);"
        )
        html = re.sub(
            r"<\?php\s*if\(\$logExploits\)\s*\{\s*"
            r"echo\s+\"Hackability\.makeRequest\(type\+'\&contents='\+encodeURIComponent\(req\.responseText\)\);\";\s*"
            r"\}\s*else\s*\{\s*"
            r"echo\s+\"Hackability\.makeRequest\(type\);\";\s*"
            r"\}\s*\?>",
            xhr_logging,
            html,
        )

        iframe_logging = (
            "Hackability.makeRequest(type+'?&url='+encodeURIComponent(url)+'&contents='+encodeURIComponent(contents));"
            if log_exploits
            else "Hackability.makeRequest(type+'?&url='+encodeURIComponent(url));"
        )
        html = re.sub(
            r"<\?php\s*if\(\$logExploits\)\s*\{\s*"
            r"echo\s+\"Hackability\.makeRequest\(type\+'\?&url='\+encodeURIComponent\(url\)\+'\&contents='\+encodeURIComponent\(contents\)\);\";\s*"
            r"\}\s*else\s*\{\s*"
            r"echo\s+\"Hackability\.makeRequest\(type\+'\?&url='\+encodeURIComponent\(url\)\);\";\s*"
            r"\}\s*\?>",
            iframe_logging,
            html,
        )

        html = re.sub(
            r"<\?php\s*if\(\$blind\)\{\s*echo 'saveResults\(\);';\s*\}\s*\?>",
            "saveResults();" if blind else "",
            html,
        )
        html = re.sub(
            r"<\?php\s*if\(\$exploits\)\{\s*echo 'Hackability\.runExploits\(\);';\s*\}\s*\?>",
            "Hackability.runExploits();" if exploits else "",
            html,
        )
        return html

    def render_inspector_index(self, path: str) -> None:
        self.logger.init()
        html = (ROOT / "inspector" / "index.php").read_text(encoding="utf-8")
        html = self.strip_initial_php(html)
        html = html.replace(
            "<?php echo htmlentities(getUrl(), ENT_QUOTES)?>",
            escape(self.current_base_url(path), quote=True),
        )
        self.ensure_no_php(html, "inspector/index.php")
        self.send_text(
            html,
            content_type="text/html; charset=UTF-8",
            extra_headers={"X-XSS-Protection": "0"},
        )

    def render_inspector_display(
        self, path: str, params: dict[str, list[str]]
    ) -> None:
        self.logger.init()
        record_id = self.int_param(params, "id", 0)
        style_href = escape(self.current_base_url(path) + "styles.css", quote=True)
        body: list[str] = [
            "<!doctype HTML>",
            "<html>",
            "<head>",
            '<meta charset="UTF-8" />',
            '<meta name="robots" content="noindex" />',
            "<title>Inspector</title>",
            f'<link href="{style_href}" rel="stylesheet" />',
            "<body>",
        ]

        if not record_id:
            body.append('<table class="displayTable">')
            body.append("<tr>")
            body.append("<th>Date of request</th>")
            body.append("<th>Object name</th>")
            body.append("<th>User agent</th>")
            body.append("<th>IP</th>")
            body.append("</tr>")
            for row in self.logger.entries():
                body.append("<tr>")
                body.append(f"<td>{escape(str(row['date_of_request']), quote=True)}</td>")
                body.append(
                    '<td><a href="display.php?id={id}">{name}</a></td>'.format(
                        id=int(row["ID"]),
                        name=escape(str(row["object_name"]), quote=True),
                    )
                )
                body.append(f"<td>{escape(str(row['user_agent']), quote=True)}</td>")
                body.append(f"<td>{escape(str(row['ip']), quote=True)}</td>")
                body.append("</tr>")
            body.append("</table>")
        else:
            saved_html = self.logger.html_for_id(record_id)
            body.append(saved_html if saved_html is not None else "<b>Unable to find record.</b>")

        body.extend(["</body>", "</html>"])
        self.send_text(
            "\n".join(body),
            content_type="text/html; charset=UTF-8",
            extra_headers={
                "Content-Security-Policy": "sandbox; default-src 'none';style-src 'self'"
            },
        )

    def render_redirect(self, params: dict[str, list[str]]) -> None:
        redirect_type = params.get("redirectType", [""])[0]
        os_name = params.get("os", [""])[0]
        target = (
            f"file://\\\\{self.request_host()}\\map\\exploit_redirect_local_file_iframe_windows"
            if os_name == "windows"
            else "file:////etc/passwd"
        )

        if redirect_type == "http":
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", target)
            self.end_headers()
        elif redirect_type == "meta":
            body = (
                "<html>\n"
                "<head>\n"
                "<!-- IGNORE THIS CONTENTS -->\n"
                f'<meta http-equiv="refresh" content="0;url={escape(target, quote=True)}" />\n'
                "</head>\n"
                "</html>"
            )
            self.send_text(body, content_type="text/html; charset=UTF-8")
        elif redirect_type == "javascript":
            body = (
                "<html>\n"
                "<head>\n"
                "<!-- IGNORE THIS CONTENTS -->\n"
                f"<script>location='{self.escape_js_single_quoted(target)}';\n"
                "</script>\n"
                "</head>\n"
                "</html>"
            )
            self.send_text(body, content_type="text/html; charset=UTF-8")
        else:
            self.send_text("", content_type="text/html; charset=UTF-8")

    def serve_static(self, path: str) -> None:
        relative = path.lstrip("/")
        if not self.is_allowed_static_path(relative):
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        file_path = (ROOT / relative).resolve()
        try:
            file_path.relative_to(ROOT)
        except ValueError:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if not file_path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        content_type = self.guess_content_type(file_path)
        data = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if getattr(self, "_send_response_body", True):
            self.wfile.write(data)

    @staticmethod
    def is_allowed_static_path(relative: str) -> bool:
        allowed_exact = {"tick.html", "inspector/styles.css"}
        allowed_prefixes = (
            "img/",
            "tests/",
            "inspector/img/",
            "inspector/js/",
        )
        if relative in allowed_exact:
            return True
        if relative == "tests/redirect.php":
            return False
        return any(relative.startswith(prefix) for prefix in allowed_prefixes)

    @staticmethod
    def guess_content_type(file_path: Path) -> str:
        custom_types = {
            ".class": "application/java-vm",
            ".js": "text/javascript; charset=UTF-8",
            ".css": "text/css; charset=UTF-8",
            ".swf": "application/x-shockwave-flash",
        }
        if file_path.suffix in custom_types:
            return custom_types[file_path.suffix]
        guessed, _ = mimetypes.guess_type(str(file_path))
        return guessed or "application/octet-stream"

    @staticmethod
    def strip_initial_php(text: str) -> str:
        if not text.startswith("<?php"):
            return text
        _, _, remainder = text.partition("?>")
        return remainder.lstrip("\r\n")

    @staticmethod
    def ensure_no_php(html: str, source: str) -> None:
        if "<?php" in html or "?>" in html:
            raise RuntimeError(f"Unrendered PHP token left in {source}")

    @staticmethod
    def escape_js_single_quoted(value: str) -> str:
        return value.replace("\\", "\\\\").replace("'", "\\'")

    @staticmethod
    def int_param(params: dict[str, list[str]], name: str, default: int) -> int:
        try:
            return int(params.get(name, [str(default)])[0])
        except (TypeError, ValueError):
            return default

    def send_text(
        self,
        body: str,
        *,
        status: HTTPStatus = HTTPStatus.OK,
        content_type: str = "text/plain; charset=UTF-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for header, value in (extra_headers or {}).items():
            self.send_header(header, value)
        self.end_headers()
        if getattr(self, "_send_response_body", True):
            self.wfile.write(data)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Serve the Rendering Engine Hackability Probe with Python."
    )
    parser.add_argument("--host", default="127.0.0.1", help="interface to bind")
    parser.add_argument("--port", default=8000, type=int, help="port to listen on")
    parser.add_argument(
        "--database",
        default=str(DEFAULT_DATABASE),
        help="SQLite database path for inspector blind results",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    server = ThreadingHTTPServer((args.host, args.port), HackabilityHandler)
    server.database_path = Path(args.database).resolve()  # type: ignore[attr-defined]
    print(f"Serving hackability probe at http://{args.host}:{args.port}/")
    print(f"Inspector results database: {server.database_path}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
