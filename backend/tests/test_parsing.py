"""Unit-тесты парсеров логов Nginx, OpenSSH и пакетной обработки."""

from datetime import timezone

from app.parsing.nginx import (
    parse_nginx_access_log,
    parse_nginx_auto_log,
    parse_nginx_error_log,
)
from app.parsing.parser import parse_batch
from app.parsing.ssh import parse_ssh_auth_log
from app.parsing.sql import parse_sql_log
from app.schemas.schemas import RawLogBatch



def test_parse_nginx_access_success() -> None:
    """Проверяет разбор корректной строки nginx access.log с query-параметрами."""
    line = (
        '127.0.0.1 - admin [15/Nov/2026:12:43:00 +0300] '
        '"POST /api/login?next=/home HTTP/1.1" 401 60 "-" "curl/8.14.1"'
    )
    event = parse_nginx_access_log(line, host="target")

    assert event is not None
    assert event.source == "nginx_access"
    assert event.event_type == "http_request"
    assert event.src_ip == "127.0.0.1"
    assert event.username == "admin"
    assert event.method == "POST"
    assert event.path == "/api/login"
    assert event.query == "next=/home"
    assert event.status == 401
    assert event.bytes == 60
    assert event.referer is None
    assert event.user_agent == "curl/8.14.1"
    assert event.ts.tzinfo == timezone.utc
    assert event.ts.hour == 9  # 12:43 +03:00 -> 09:43 UTC


def test_parse_nginx_access_malformed_and_empty() -> None:
    """Проверяет обработку пустых, битых и некорректных строк access.log."""
    assert parse_nginx_access_log("", host="target") is None
    assert parse_nginx_access_log("invalid log line", host="target") is None

    broken_req = '10.0.0.5 - - [15/Nov/2026:12:43:00 +0000] "-" 400 0 "-" "-"'
    event = parse_nginx_access_log(broken_req, host="target")
    assert event is not None
    assert event.method is None
    assert event.path is None
    assert event.status == 400
    assert event.user_agent is None


def test_parse_nginx_error_with_client_and_system() -> None:
    """Проверяет разбор клиентской и системной строк nginx error.log."""
    client_err = (
        '2026/11/15 12:43:23 [error] 12#12: *56 open() "/var/www/.env" '
        'failed (2: No such file or directory), client: 192.168.1.10, '
        'server: localhost, request: "GET /.env?x=1 HTTP/1.1", host: "target"'
    )
    event = parse_nginx_error_log(client_err, host="target")

    assert event is not None
    assert event.source == "nginx_error"
    assert event.event_type == "nginx_error"
    assert event.src_ip == "192.168.1.10"
    assert event.method == "GET"
    assert event.path == "/.env"
    assert event.query == "x=1"
    assert event.message is not None and event.message.startswith("[error]")

    sys_err = "2026/11/15 12:40:00 [emerg] 1#1: bind() to 0.0.0.0:80 failed"
    sys_event = parse_nginx_error_log(sys_err, host="target")
    assert sys_event is not None
    assert sys_event.src_ip is None
    assert sys_event.path is None
    assert sys_event.message == "[emerg] bind() to 0.0.0.0:80 failed"


def test_parse_nginx_auto_detects_type() -> None:
    """Проверяет автоопределение access и error при source='nginx'."""
    access_line = (
        '127.0.0.1 - - [15/Nov/2026:12:43:00 +0000] "GET / HTTP/1.1" 200 12 "-" "curl"'
    )
    error_line = "2026/11/15 12:40:00 [warn] 1#1: worker_connections not enough"

    ev_access = parse_nginx_auto_log(access_line, host="target")
    ev_error = parse_nginx_auto_log(error_line, host="target")

    assert ev_access is not None and ev_access.source == "nginx_access"
    assert ev_error is not None and ev_error.source == "nginx_error"


def test_parse_ssh_events() -> None:
    """Проверяет классификацию основных событий SSH без syslog-шапки."""
    fail = parse_ssh_auth_log(
        "Failed password for invalid user test from 172.18.0.1 port 55194 ssh2",
        host="target",
    )
    assert fail is not None
    assert fail.event_type == "ssh_auth_failure"
    assert fail.username == "test"
    assert fail.src_ip == "172.18.0.1"
    assert fail.src_port == 55194
    assert fail.auth_method == "password"

    ok = parse_ssh_auth_log(
        "Accepted password for test_user from 172.18.0.1 port 48064 ssh2",
        host="target",
    )
    assert ok is not None
    assert ok.event_type == "ssh_auth_success"
    assert ok.username == "test_user"
    assert ok.src_port == 48064

    inv = parse_ssh_auth_log(
        "Invalid user admin from 172.18.0.1 port 55194",
        host="target",
    )
    assert inv is not None and inv.event_type == "ssh_invalid_user"

    disc = parse_ssh_auth_log(
        "Disconnected from user test_user 172.18.0.1 port 48064",
        host="target",
    )
    assert disc is not None and disc.event_type == "ssh_disconnect"

    noise = parse_ssh_auth_log(
        "Could not get shadow information for NOUSER",
        host="target",
    )
    assert noise is not None
    assert noise.event_type == "other"
    assert noise.src_ip is None


def test_parse_ssh_with_syslog_headers() -> None:
    """Проверяет парсинг SSH-строк с ISO и BSD syslog-заголовками."""
    iso_line = (
        "2026-11-15T12:43:00+03:00 target sshd[42]: "
        "Accepted publickey for root from 10.0.0.1 port 2222 ssh2"
    )
    ev_iso = parse_ssh_auth_log(iso_line, host="target")
    assert ev_iso is not None
    assert ev_iso.event_type == "ssh_auth_success"
    assert ev_iso.auth_method == "publickey"
    assert ev_iso.ts.hour == 9

    bsd_line = (
        "Nov  5 12:43:00 target sshd[42]: "
        "Failed password for test_user from 10.0.0.2 port 5000 ssh2"
    )
    ev_bsd = parse_ssh_auth_log(bsd_line, host="target")
    assert ev_bsd is not None
    assert ev_bsd.ts.month == 11
    assert ev_bsd.ts.day == 5


def test_parse_batch_dedup_and_stats() -> None:
    """Проверяет подсчёт skipped и уникальность dedup_key внутри одного батча."""
    batch = RawLogBatch(
        hostname="target",
        source="ssh",
        logs=[
            "Failed password for test from 172.18.0.1 port 55194 ssh2",
            "Failed password for test from 172.18.0.1 port 55194 ssh2",
            "   ",
        ],
    )
    parsed = parse_batch(batch)

    assert len(parsed.events) == 2
    assert parsed.skipped == 1
    assert parsed.errors == 0
    assert parsed.events[0].dedup_key != parsed.events[1].dedup_key


def test_parse_sql_log_events() -> None:
    """Проверяет парсинг логов PostgreSQL (запрос, ошибка, отказ входа)."""
    query_line = (
        "2026-11-15 12:43:10 UTC [42] app_user@app_db [172.18.0.5] "
        "LOG: statement: SELECT * FROM users WHERE id = 1 OR 1=1"
    )
    ev_query = parse_sql_log(query_line, host="target")
    assert ev_query is not None
    assert ev_query.source == "sql"
    assert ev_query.event_type == "sql_query"
    assert ev_query.src_ip == "172.18.0.5"
    assert ev_query.username == "app_user"
    assert ev_query.message == "SELECT * FROM users WHERE id = 1 OR 1=1"

    auth_line = (
        "2026-11-15 12:43:05 UTC [42] [172.18.0.6] "
        'FATAL: password authentication failed for user "admin"'
    )
    ev_auth = parse_sql_log(auth_line, host="target")
    assert ev_auth is not None
    assert ev_auth.event_type == "sql_auth_failure"
    assert ev_auth.username == "admin"
    assert ev_auth.src_ip == "172.18.0.6"

    err_line = '2026-11-15 12:43:00 UTC [42] postgres@app ERROR: syntax error at "\'"'
    ev_err = parse_sql_log(err_line, host="target")
    assert ev_err is not None
    assert ev_err.event_type == "sql_error"
    assert ev_err.src_ip is None