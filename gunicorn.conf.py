"""Gunicorn settings for serving ``wsgi:app`` in production.

Gunicorn loads this file automatically from its working directory (the
container's /app). Every value can be tuned through the environment variables
below; see docs/DEPLOYMENT.md for sizing. Gunicorn runs on Linux/macOS only.

Proxy headers: Gunicorn is told to trust no front-end. The application's
ProxyFix (TRUSTED_PROXY_COUNT, app/__init__.py) is the single place where
X-Forwarded-* headers are honoured, so the two cannot disagree and a client
cannot spoof its address or scheme unless that count says a proxy is there.
"""

from __future__ import annotations

import os


def _positive_int(name: str, default: int, *, maximum: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise RuntimeError(f"{name} must be an integer.") from None
    if not 1 <= value <= maximum:
        raise RuntimeError(f"{name} must be between 1 and {maximum}.")
    return value


# Platforms such as Cloud Run, Render or Fly.io say which port to listen on.
bind = f"0.0.0.0:{_positive_int('PORT', 8000, maximum=65_535)}"

# Threads suit this workload: requests wait on PostgreSQL, SMTP or the AI
# provider. Memory, not CPU, is the usual limit: each sign-in hashes a password
# with Argon2id (64 MiB by default), so plan for workers x threads x 64 MiB.
worker_class = "gthread"
workers = _positive_int("WEB_CONCURRENCY", 2, maximum=64)
threads = _positive_int("GUNICORN_THREADS", 4, maximum=64)

# A request runs for at most about REQUEST_TIMEOUT (AI call, 10 s) plus the
# database statement timeout (5 s); 30 s leaves headroom before a worker is
# declared hung. Shutdown: in-flight requests get graceful_timeout seconds
# after SIGTERM, which must stay below the orchestrator's stop grace period
# (stop_grace_period: 30s in docker-compose.prod.yml).
timeout = _positive_int("GUNICORN_TIMEOUT", 30, maximum=300)
graceful_timeout = _positive_int("GUNICORN_GRACEFUL_TIMEOUT", 25, maximum=300)
keepalive = 5

# Recycle workers now and then so slow leaks cannot accumulate.
max_requests = 1_000
max_requests_jitter = 100

# Request-line and header limits (the body limit is MAX_REQUEST_SIZE in Flask).
limit_request_line = 4_094
limit_request_fields = 100
limit_request_field_size = 8_190
# Drop headers whose names cannot be mapped unambiguously (e.g. with underscores).
header_map = "drop"

# Trust no front-end inside Gunicorn (see the module docstring).
forwarded_allow_ips = ""
secure_scheme_headers: dict[str, str] = {}
forwarder_headers = ""

# Each worker builds its own application and database pool after the fork.
# Preloading would share the startup check's connection across processes.
preload_app = False

# The application writes one structured JSON line per request, without query
# strings (they can hold search terms). Gunicorn's access log would repeat the
# full request line, so it stays off. Errors go to stderr.
accesslog = None
errorlog = "-"
loglevel = os.environ.get("GUNICORN_LOG_LEVEL", "info")

# The heartbeat file on a RAM-backed filesystem cannot block a worker.
worker_tmp_dir = "/dev/shm" if os.path.isdir("/dev/shm") else None

# No runtime management socket (`gunicornc`) inside a web container.
control_socket_disable = True

proc_name = "phishguard-api"


# Prometheus multi-process metrics (app/observability.py): with
# PROMETHEUS_MULTIPROC_DIR set, each worker writes its samples there and a
# scrape merges them. Stale files from a previous run would be merged too, so
# the directory starts empty, and a dead worker's live gauges are retired.
#
# A dead worker's counters and histograms must keep counting, so they cannot
# simply be deleted; left alone, every recycled worker (max_requests) would
# leave ~30 KiB behind and fill the container's 16 MiB /tmp within days of
# steady traffic. The master therefore folds them into one archive file per
# type, under an exclusive lock that scrapes take shared, so a scrape never
# sees a file vanish or a value counted twice.
METRICS_ARCHIVE_LOCK = ".archive.lock"  # the same name as in app/observability.py
ARCHIVED_METRIC_TYPES = ("counter", "histogram")


def archive_dead_worker(directory: str, pid: int) -> None:
    """Add a dead worker's counter and histogram samples to the archive files, then delete its files."""
    from prometheus_client.mmap_dict import MmapedDict

    with _ExclusiveMetricsLock(directory):
        for kind in ARCHIVED_METRIC_TYPES:
            source = os.path.join(directory, f"{kind}_{pid}.db")
            if not os.path.exists(source):
                continue
            archive = MmapedDict(os.path.join(directory, f"{kind}_archive.db"))
            try:
                for key, value, _timestamp, _position in MmapedDict.read_all_values_from_file(source):
                    current, _ = archive.read_value(key)
                    archive.write_value(key, current + value, 0.0)
            finally:
                archive.close()
            os.remove(source)


class _ExclusiveMetricsLock:
    def __init__(self, directory: str) -> None:
        self._path = os.path.join(directory, METRICS_ARCHIVE_LOCK)
        self._handle = None

    def __enter__(self) -> None:
        try:
            import fcntl
        except ImportError:  # not POSIX, so not Gunicorn: nothing runs concurrently
            return
        self._handle = open(self._path, "a")  # noqa: SIM115 -- closed in __exit__
        fcntl.flock(self._handle, fcntl.LOCK_EX)

    def __exit__(self, *exc_info) -> None:
        if self._handle is not None:
            self._handle.close()  # releases the lock
            self._handle = None


def on_starting(server) -> None:  # noqa: ANN001 -- Gunicorn server hook
    directory = os.environ.get("PROMETHEUS_MULTIPROC_DIR", "").strip()
    if not directory:
        return
    os.makedirs(directory, mode=0o700, exist_ok=True)
    for name in os.listdir(directory):
        if name.endswith(".db"):
            os.remove(os.path.join(directory, name))


def child_exit(server, worker) -> None:  # noqa: ANN001 -- Gunicorn server hook
    directory = os.environ.get("PROMETHEUS_MULTIPROC_DIR", "").strip()
    if directory:
        from prometheus_client import multiprocess

        multiprocess.mark_process_dead(worker.pid, directory)
        try:
            archive_dead_worker(directory, worker.pid)
        except Exception:  # noqa: BLE001 -- never take the master down; the files just stay
            server.log.exception("metrics_archive_failed")
