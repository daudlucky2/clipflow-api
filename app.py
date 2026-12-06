raw_url = payload.get("url", "")
    media_format = str(payload.get("format", "mp4")).lower().strip()
    quality = str(payload.get("quality", "best")).lower().strip()
    playlist = bool(payload.get("playlist", False))

    if media_format not in ALLOWED_FORMATS:
        return jsonify({"error": "Invalid format. Supported values: mp4, webm, mp3."}), 400

    if media_format != "mp3" and quality not in ALLOWED_QUALITIES:
        return jsonify({"error": "Invalid quality. Supported values: best, 1080, 720, 480, 360."}), 400

    if _active_or_queued_count() >= MAX_QUEUED_JOBS:
        return jsonify({"error": "Download queue is currently full. Please retry shortly."}), 503

    try:
        validated_url = validate_public_url_and_redirects(raw_url)
    except SecurityValidationError as sec_err:
        return jsonify({"error": str(sec_err)}), 400

    job_id = str(uuid.uuid4())
    now = time.time()
    job_record: Dict[str, Any] = {
        "job_id": job_id,
        "status": "queued",
        "progress": 0.0,
        "message": "Queued for processing...",
        "format": media_format,
        "quality": "best" if media_format == "mp3" else quality,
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

    executor.submit(_run_download_job, job_id, validated_url, media_format, quality, playlist)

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
        return jsonify({"error": "Invalid job ID format."}), 400

    job = _get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found or expired."}), 404

    response_data = {
        "job_id": job["job_id"],
        "status": job["status"],
        "progress": job["progress"],
        "message": job["message"],
        "filename": job.get("filename"),
        "filesize": job.get("filesize"),
        "error": job.get("error"),
        "download_url": f"/api/jobs/{job['job_id']}/file" if job["status"] == "completed" else None,
    }
    return jsonify(response_data), 200


@app.get("/api/jobs/<job_id>/file")
@limiter.limit("30 per minute")
def download_job_file(job_id: str):
    try:
        parsed_uuid = str(uuid.UUID(job_id))
    except ValueError:
        return jsonify({"error": "Invalid job ID format."}), 400

    job = _get_job(parsed_uuid)
    if not job:
        return jsonify({"error": "Download job not found or expired."}), 404

    if job.get("status") != "completed" or not job.get("file_path"):
        return jsonify({"error": "File is not ready for download."}), 409

    file_path = Path(job["file_path"]).resolve()
    expected_root = (TEMP_DIR / parsed_uuid).resolve()
    try:
        common = os.path.commonpath([str(expected_root), str(file_path)])
    except ValueError:
        return jsonify({"error": "Invalid file path."}), 403

    if common != str(expected_root) or not file_path.is_file():
        return jsonify({"error": "Downloaded file is no longer available."}), 404

    return send_file(
        file_path,
        as_attachment=True,
        download_name=job.get("filename") or file_path.name,
        conditional=True,
    )


@app.errorhandler(429)
def handle_rate_limit(_exc):
    return jsonify({"error": "Too many requests. Please wait a moment before trying again."}), 429


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8000"))
    app.run(host="0.0.0.0", port=port, debug=False)
