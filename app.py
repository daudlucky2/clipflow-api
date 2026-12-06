
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import threading
import time
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests
import yt_dlp
from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix

load_dotenv()

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("clipflow.api")

ALLOWED_ORIGIN_RAW = os.getenv("ALLOWED_ORIGIN", "").strip()
ALLOWED_ORIGINS = [
    o.strip().rstrip("/")
    for o in ALLOWED_ORIGIN_RAW.split(",")
    if o.strip()
]

TEMP_DIR = Path(
    os.getenv("TEMP_DIR", "/tmp/clipflow_jobs")
).resolve()

JOBS_META_DIR = TEMP_DIR / "_meta"

TEMP_DIR.mkdir(parents=True, exist_ok=True)
JOBS_META_DIR.mkdir(parents=True, exist_ok=True)

MAX_FILESIZE_MB = int(os.getenv("MAX_FILESIZE_MB", "500"))
MAX_FILESIZE_BYTES = MAX_FILESIZE_MB * 1024 * 1024

MAX_PLAYLIST_ITEMS = int(os.getenv("MAX_PLAYLIST_ITEMS", "15"))
MAX_CONCURRENT_JOBS = int(os.getenv("MAX_CONCURRENT_JOBS", "2"))
MAX_QUEUED_JOBS = int(os.getenv("MAX_QUEUED_JOBS", "20"))

FILE_TTL_SECONDS = int(os.getenv("FILE_TTL_SECONDS", "1800"))
CLEANUP_INTERVAL_SECONDS = int(
    os.getenv("CLEANUP_INTERVAL_SECONDS", "300")
)

RATE_LIMIT_CREATE = os.getenv(
    "RATE_LIMIT_CREATE", "10 per minute"
)

RATE_LIMIT_STATUS = os.getenv(
    "RATE_LIMIT_STATUS", "120 per minute"
)

ALLOWED_FORMATS = {"mp4", "webm", "mp3"}
ALLOWED_QUALITIES = {"best", "1080", "720", "480", "360"}
ALLOWED_SCHEMES = {"http", "https"}

MAX_URL_LENGTH = 2048
MAX_REDIRECT_HOPS = 5

app = Flask(__name__)

app.wsgi_app = ProxyFix(
    app.wsgi_app,
    x_for=1,
    x_proto=1,
    x_host=1,
)

app.config["JSON_SORT_KEYS"] = False

if ALLOWED_ORIGINS:
    CORS(
        app,
        resources={
            r"/api/*": {"origins": ALLOWED_ORIGINS}
        },
        methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
        max_age=600,
    )
else:
    logger.warning(
        "ALLOWED_ORIGIN is not set. "
        "Cross-origin browser requests will be blocked by CORS."
    )

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    storage_uri=os.getenv(
        "RATELIMIT_STORAGE_URI",
        "memory://",
    ),
    default_limits=[],
)

executor = ThreadPoolExecutor(
    max_workers=MAX_CONCURRENT_JOBS,
    thread_name_prefix="clipflow-worker",
)

jobs_lock = threading.Lock()

jobs_store: Dict[str, Dict[str, Any]] = {}


@app.after_request
def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"

    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate, max-age=0"
        )

    return response


class SecurityValidationError(ValueError):
    pass


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if (
        isinstance(ip_obj, ipaddress.IPv6Address)
        and ip_obj.ipv4_mapped
    ):
        ip_obj = ip_obj.ipv4_mapped

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False

    return ip_obj.is_global


def _resolve_and_verify_host(
    hostname: str,
    port: Optional[int],
) -> None:

    if not hostname:
        raise SecurityValidationError(
            "URL is missing a valid hostname."
        )

    lowered = hostname.lower().rstrip(".")

    if (
        lowered in {"localhost", "ip6-localhost"}
        or lowered.endswith(
            (".local", ".internal", ".localhost")
        )
    ):
        raise SecurityValidationError(
            "Access to local or internal hostnames is forbidden."
        )

    target_port = port or 443

    try:
        addr_info = socket.getaddrinfo(
            hostname,
            target_port,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise SecurityValidationError(
            "Could not resolve target hostname."
        ) from exc

    if not addr_info:
        raise SecurityValidationError(
            "Hostname resolved to no network addresses."
        )

    for entry in addr_info:
        ip_raw = entry[4][0]
        ip_clean = ip_raw.split("%")[0]

        if not _is_public_ip(ip_clean):
            raise SecurityValidationError(
                "Connections to private, loopback, "
                "or reserved IP addresses are forbidden."
            )


def _validate_url_syntax(
    raw_url: str,
) -> Tuple[str, str, Optional[int]]:

    if not isinstance(raw_url, str):
        raise SecurityValidationError(
            "URL must be a string."
        )

    cleaned = raw_url.strip()

    if not cleaned:
        raise SecurityValidationError("URL is required.")

    if len(cleaned) > MAX_URL_LENGTH:
        raise SecurityValidationError(
            f"URL exceeds maximum length of "
            f"{MAX_URL_LENGTH} characters."
        )

    parsed = urlparse(cleaned)

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise SecurityValidationError(
            "Only http and https URLs are permitted."
        )

    if parsed.username or parsed.password:
        raise SecurityValidationError(
            "URLs containing embedded credentials are not permitted."
        )

    if not parsed.netloc or not parsed.hostname:
        raise SecurityValidationError(
            "URL must contain a valid domain name."
        )

    return cleaned, parsed.hostname, parsed.port


def validate_public_url_and_redirects(raw_url: str) -> str:

    current_url, hostname, port = _validate_url_syntax(
        raw_url
    )

    _resolve_and_verify_host(hostname, port)

    session = requests.Session()
    session.trust_env = False

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (compatible; ClipFlowValidator/1.0)"
        ),
        "Accept": "*/*",
    }

    for _ in range(MAX_REDIRECT_HOPS):

        try:
            resp = session.head(
                current_url,
                allow_redirects=False,
                timeout=6,
                headers=headers,
            )

            if resp.status_code == 405:
                resp.close()

                resp = session.get(
                    current_url,
                    allow_redirects=False,
                    stream=True,
                    timeout=6,
                    headers=headers,
                )

            resp.close()

        except requests.RequestException:
            return current_url

        if 300 <= resp.status_code < 400:

            location = resp.headers.get("Location")

            if not location:
                break

            next_url = urljoin(current_url, location)

            (
                next_cleaned,
                next_host,
                next_port,
            ) = _validate_url_syntax(next_url)

            _resolve_and_verify_host(
                next_host,
                next_port,
            )

            current_url = next_cleaned

        else:
            break

    else:
        raise SecurityValidationError(
            "Too many HTTP redirects while validating URL."
        )

    return current_url


def _meta_path(job_id: str) -> Path:
    return JOBS_META_DIR / f"{job_id}.json"


def _save_job(job: Dict[str, Any]) -> None:

    path = _meta_path(job["job_id"])
    tmp_path = path.with_suffix(".tmp")

    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(job, fh)

    os.replace(tmp_path, path)


def _update_job(
    job_id: str,
    **updates: Any,
) -> Optional[Dict[str, Any]]:

    with jobs_lock:

        job = jobs_store.get(job_id)

        if not job:
            return None

        job.update(updates)

        snapshot = dict(job)

        _save_job(snapshot)

        return snapshot


def _get_job(
    job_id: str,
) -> Optional[Dict[str, Any]]:

    with jobs_lock:

        job = jobs_store.get(job_id)

        if job:
            return dict(job)

    meta_file = _meta_path(job_id)

    if meta_file.exists():

        try:
            with open(meta_file, "r", encoding="utf-8") as fh:
                return json.load(fh)

        except (OSError, json.JSONDecodeError):
            return None

    return None


def _active_or_queued_count() -> int:

    with jobs_lock:

        return sum(
            1
            for j in jobs_store.values()
            if j.get("status")
            in {"queued", "downloading", "processing"}
        )


def _cleanup_expired_jobs_loop() -> None:

    while True:

        time.sleep(CLEANUP_INTERVAL_SECONDS)

        now = time.time()

        expired_ids: List[str] = []

        with jobs_lock:

            for jid, job in list(jobs_store.items()):

                is_finished = job.get("status") in {
                    "completed",
                    "failed",
                }

                age = now - float(
                    job.get("created_at", now)
                )

                if (
                    is_finished
                    and age > FILE_TTL_SECONDS
                ) or (
                    age > FILE_TTL_SECONDS * 3
                ):
                    expired_ids.append(jid)

            for jid in expired_ids:
                jobs_store.pop(jid, None)

        for jid in expired_ids:

            job_dir = TEMP_DIR / jid

            shutil.rmtree(
                job_dir,
                ignore_errors=True,
            )

            try:
                _meta_path(jid).unlink(
                    missing_ok=True
                )
            except OSError:
                pass

        try:

            for entry in TEMP_DIR.iterdir():

                if (
                    entry.name == "_meta"
                    or not entry.is_dir()
                ):
                    continue

                if (
                    now - entry.stat().st_mtime
                ) > FILE_TTL_SECONDS * 2:

                    if entry.name not in jobs_store:
                        shutil.rmtree(
                            entry,
                            ignore_errors=True,
                        )

        except OSError:
            pass


cleanup_thread = threading.Thread(
    target=_cleanup_expired_jobs_loop,
    daemon=True,
    name="clipflow-cleanup",
)

cleanup_thread.start()


def _build_format_selector(
    media_format: str,
    quality: str,
) -> str:

    if media_format == "mp3":
        return "bestaudio/best"

    height_cap = (
        ""
        if quality == "best"
        else f"[height<={quality}]"
    )

    if media_format == "mp4":

        return (
            f"bestvideo[ext=mp4]{height_cap}+bestaudio[ext=m4a]/"
            f"bestvideo{height_cap}+bestaudio/"
            f"best[ext=mp4]{height_cap}/"
            f"best{height_cap}/best"
        )

    if media_format == "webm":

        return (
            f"bestvideo[ext=webm]{height_cap}+bestaudio[ext=webm]/"
            f"bestvideo{height_cap}+bestaudio/"
            f"best[ext=webm]{height_cap}/"
            f"best{height_cap}/best"
        )

    return "best"


def _sanitize_filename(
    name: str,
    fallback: str = "clipflow_media",
) -> str:

    cleaned = re.sub(
        r"[^A-Za-z0-9._-]+",
        "_",
        name,
    ).strip("._")

    return cleaned[:120] or fallback


def _run_download_job(
    job_id: str,
    url: str,
    media_format: str,
    quality: str,
    playlist: bool,
) -> None:

    job_dir = (TEMP_DIR / job_id).resolve()

    out_dir = job_dir / "output"

    out_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    _update_job(
        job_id,
        status="downloading",
        progress=0.0,
        message="Inspecting media source...",
    )

    def match_filter(
        info_dict: Dict[str, Any],
        *,
        incomplete: bool = False,
    ) -> Optional[str]:

        if (
            info_dict.get("is_drm")
            or info_dict.get("drm")
        ):
            return "DRM-protected media is not supported."

        for key in ("webpage_url", "url"):

            candidate = info_dict.get(key)

            if (
                isinstance(candidate, str)
                and candidate.startswith(
                    ("http://", "https://")
                )
            ):

                try:
                    _, h, p = _validate_url_syntax(
                        candidate
                    )

                    _resolve_and_verify_host(h, p)

                except SecurityValidationError as sec_err:
                    return str(sec_err)

        return None

    def progress_hook(data: Dict[str, Any]) -> None:

        state = data.get("status")

        info = data.get("info_dict") or {}

        n_entries = (
            int(info.get("n_entries") or 1)
            if playlist
            else 1
        )

        playlist_index = (
            int(info.get("playlist_index") or 1)
            if playlist
            else 1
        )

        n_entries = max(
            1,
            min(n_entries, MAX_PLAYLIST_ITEMS),
        )

        if state == "downloading":

            downloaded = float(
                data.get("downloaded_bytes") or 0
            )

            total = float(
                data.get("total_bytes")
                or data.get("total_bytes_estimate")
                or 0
            )

            if total > 0:

                item_pct = min(
                    100.0,
                    (downloaded / total) * 100.0,
                )

                overall_pct = (
                    (
                        (playlist_index - 1)
                        + (item_pct / 100.0)
                    )
                    / n_entries
                ) * 100.0

                overall_pct = round(
                    min(99.0, max(0.0, overall_pct)),
                    1,
                )

                prefix = (
                    f"Downloading item "
                    f"{playlist_index}/{n_entries}..."
                    if n_entries > 1
                    else "Downloading media..."
                )

                _update_job(
                    job_id,
                    status="downloading",
                    progress=overall_pct,
                    message=prefix,
                )

            else:

                _update_job(
                    job_id,
                    status="downloading",
                    message="Downloading media stream...",
                )

        elif state == "finished":

            _update_job(
                job_id,
                status="processing",
                progress=(
                    95.0
                    if n_entries == 1
                    else round(
                        (playlist_index / n_entries) * 95.0,
                        1,
                    )
                ),
                message="Merging and finalizing with FFmpeg...",
            )

    def postprocessor_hook(data: Dict[str, Any]) -> None:

        if data.get("status") == "started":

            _update_job(
                job_id,
                status="processing",
                progress=97.0,
                message="Converting media format...",
            )

    ydl_opts: Dict[str, Any] = {

        "format": _build_format_selector(
            media_format,
            quality,
        ),

        "outtmpl": str(
            out_dir / "%(title).80s [%(id)s].%(ext)s"
        ),

        "restrictfilenames": True,
        "noplaylist": not playlist,

        "playlistend": (
            MAX_PLAYLIST_ITEMS
            if playlist
            else 1
        ),

        "max_filesize": MAX_FILESIZE_BYTES,
        "allow_unplayable_formats": False,

        "socket_timeout": 20,
        "retries": 2,
        "fragment_retries": 2,

        "quiet": True,
        "no_warnings": True,
        "noprogress": True,

        "cookiefile": None,
        "cachedir": False,

        "match_filter": match_filter,
        "progress_hooks": [progress_hook],
        "postprocessor_hooks": [postprocessor_hook],
    }

    if media_format == "mp3":

        ydl_opts["postprocessors"] = [
            {
                "key": "FFmpegExtractAudio",
                "preferredcodec": "mp3",
                "preferredquality": "192",
            }
        ]

    elif media_format in {"mp4", "webm"}:

        ydl_opts["merge_output_format"] = media_format

    try:

        with yt_dlp.YoutubeDL(ydl_opts) as ydl:
            ydl.download([url])

        produced_files = [
            p
            for p in out_dir.iterdir()
            if (
                p.is_file()
                and not p.name.endswith(
                    (".part", ".ytdl", ".temp")
                )
            )
        ]

        if not produced_files:

            raise RuntimeError(
                "No downloadable file was produced. "
                "The media may exceed size limits "
                "or lack compatible streams."
            )

        total_size = sum(
            f.stat().st_size
            for f in produced_files
        )

        if total_size > MAX_FILESIZE_BYTES:

            raise RuntimeError(
                f"Output exceeds the "
                f"{MAX_FILESIZE_MB} MB server limit."
            )

        if len(produced_files) == 1:

            final_path = produced_files[0]

            final_name = _sanitize_filename(
                final_path.name,
                f"clipflow_{job_id[:8]}.{media_format}",
            )

        else:

            zip_name = (
                f"clipflow_playlist_{job_id[:8]}.zip"
            )

            final_path = job_dir / zip_name

            with zipfile.ZipFile(
                final_path,
                mode="w",
                compression=zipfile.ZIP_STORED,
            ) as zf:

                for media_file in sorted(produced_files):

                    zf.write(
                        media_file,
                        arcname=_sanitize_filename(
                            media_file.name,
                            media_file.name,
                        ),
                    )

            final_name = zip_name

        final_size = final_path.stat().st_size

        if final_size > MAX_FILESIZE_BYTES:

            raise RuntimeError(
                f"Final file exceeds the "
                f"{MAX_FILESIZE_MB} MB server limit."
            )

        _update_job(
            job_id,
            status="completed",
            progress=100.0,
            message="Ready for download.",
            file_path=str(final_path),
            filename=final_name,
            filesize=final_size,
            error=None,
        )

    except yt_dlp.utils.DownloadError as exc:

        logger.warning(
            "Job %s download error: %s",
            job_id,
            exc,
        )

        shutil.rmtree(
            job_dir,
            ignore_errors=True,
        )

        _update_job(
            job_id,
            status="failed",
            error=(
                "Could not download this media. "
                "Ensure the URL is public, non-DRM, "
                "and supported."
            ),
            message="Download failed.",
        )

    except Exception as exc:

        logger.exception(
            "Job %s failed",
            job_id,
        )

        shutil.rmtree(
            job_dir,
            ignore_errors=True,
        )

        _update_job(
            job_id,
            status="failed",
            error=str(exc) or "Media processing failed.",
            message="Download failed.",
        )


@app.get("/health")
def health_check():

    return jsonify(
        {
            "status": "ok",
            "service": "clipflow-api",
        }
    ), 200


@app.post("/api/jobs")
@limiter.limit(RATE_LIMIT_CREATE)
def create_job():

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):

        return jsonify(
            {
                "error": "Request body must be valid JSON."
            }
        ), 400

    raw_url = payload.get("url", "")

    media_format = str(
        payload.get("format", "mp4")
    ).lower().strip()

    quality = str(
        payload.get("quality", "best")
    ).lower().strip()

    playlist = bool(
        payload.get("playlist", False)
    )

    if media_format not in ALLOWED_FORMATS:

        return jsonify(
            {
                "error": (
                    "Invalid format. "
                    "Supported values: mp4, webm, mp3."
                )
            }
        ), 400

    if (
        media_format != "mp3"
        and quality not in ALLOWED_QUALITIES
    ):

        return jsonify(
            {
                "error": (
                    "Invalid quality. "
                    "Supported values: best, 1080, 720, 480, 360."
                )
            }
        ), 400

    if _active_or_queued_count() >= MAX_QUEUED_JOBS:

        return jsonify(
            {
                "error": (
                    "Download queue is currently full. "
                    "Please retry shortly."
                )
            }
        ), 503

    try:

        validated_url = validate_public_url_and_redirects(
            raw_url
        )

    except SecurityValidationError as sec_err:

        return jsonify(
            {
                "error": str(sec_err)
            }
        ), 400

    job_id = str(uuid.uuid4())

    now = time.time()

    job_record: Dict[str, Any] = {

        "job_id": job_id,
        "status": "queued",
        "progress": 0.0,

        "message": "Queued for processing...",

        "format": media_format,

        "quality": (
            "best"
            if media_format == "mp3"
            else quality
        ),

        "playlist": playlist,

        "filename": None,
        "filesize": None,
        "file_path": None,

        "error": None,

        "created_at": now,
    }

    with jobs_lock:

        jobs_store[job_id] = job_record

        _save_job(job_record)

    executor.submit(
        _run_download_job,
        job_id,
        validated_url,
        media_format,
        quality,
        playlist,
    )

    return (
        jsonify(
            {
                "job_id": job_id,
                "status": "queued",
                "progress": 0.0,
                "message": "Queued for processing...",
            }
        ),
        202,
    )


@app.get("/api/jobs/<job_id>")
@limiter.limit(RATE_LIMIT_STATUS)
def get_job_status(job_id: str):

    try:
        uuid.UUID(job_id)

    except ValueError:

        return jsonify(
            {
                "error": "Invalid job ID format."
            }
        ), 400

    job = _get_job(job_id)

    if not job:

        return jsonify(
            {
                "error": "Job not found or expired."
            }
        ), 404

    response_data = {

        "job_id": job["job_id"],

        "status": job["status"],

        "progress": job["progress"],

        "message": job["message"],

        "filename": job.get("filename"),

        "filesize": job.get("filesize"),

        "error": job.get("error"),

        "download_url": (
            f"/api/jobs/{job['job_id']}/file"
            if job["status"] == "completed"
            else None
        ),
    }

    return jsonify(response_data), 200


@app.get("/api/jobs/<job_id>/file")
@limiter.limit("30 per minute")
def download_job_file(job_id: str):

    try:
        parsed_uuid = str(uuid.UUID(job_id))

    except ValueError:

        return jsonify(
            {
                "error": "Invalid job ID format."
            }
        ), 400

    job = _get_job(parsed_uuid)

    if not job:

        return jsonify(
            {
                "error": "Download job not found or expired."
            }
        ), 404

    if (
        job.get("status") != "completed"
        or not job.get("file_path")
    ):

        return jsonify(
            {
                "error": "File is not ready for download."
            }
        ), 409

    file_path = Path(
        job["file_path"]
    ).resolve()

    expected_root = (
        TEMP_DIR / parsed_uuid
    ).resolve()

    try:

        common = os.path.commonpath(
            [
                str(expected_root),
                str(file_path),
            ]
        )

    except ValueError:

        return jsonify(
            {
                "error": "Invalid file path."
            }
        ), 403

    if (
        common != str(expected_root)
        or not file_path.is_file()
    ):

        return jsonify(
            {
                "error": "Downloaded file is no longer available."
            }
        ), 404

    return send_file(
        file_path,
        as_attachment=True,
        download_name=(
            job.get("filename")
            or file_path.name
        ),
        conditional=True,
    )


@app.errorhandler(429)
def handle_rate_limit(_exc):

    return jsonify(
        {
            "error": (
                "Too many requests. "
                "Please wait a moment before trying again."
            )
        }
    ), 429


if __name__ == "__main__":

    port = int(
        os.getenv("PORT", "8000")
    )

    app.run(
        host="0.0.0.0",
        port=port,
        debug=False,
    )
