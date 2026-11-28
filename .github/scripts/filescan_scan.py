#!/usr/bin/env python3
"""Scan selected repository files with Filescan.io.

Filescan runs a sample through a sandbox and returns one aggregated verdict,
instead of the per-vendor signatures VirusTotal reports. The script has no
third-party dependencies and fails the job on a malicious verdict.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

DEFAULT_API_BASE = "https://www.filescan.io"
# Cloudflare in front of filescan.io rejects urllib's default user agent.
USER_AGENT = (
    "route10-suricata-runner-filescan/1.0 "
    "(+https://github.com/unflawed-code/route10-suricata-runner)"
)
MALICIOUS_VERDICTS = {"malicious", "likely_malicious"}
SUSPICIOUS_VERDICTS = {"suspicious"}
SAFE_VERDICTS = {"no_threat", "benign", "informational"}
DEFAULT_POLL_SECONDS = 15
DEFAULT_MAX_POLLS = 60
RATE_LIMIT_RETRIES = 3

ARCHIVE_EXTENSIONS = (
    ".7z",
    ".apk",
    ".deb",
    ".gz",
    ".ipk",
    ".rar",
    ".rpm",
    ".tar",
    ".tar.gz",
    ".tar.xz",
    ".tgz",
    ".txz",
    ".xz",
    ".zip",
    ".zst",
)
SCRIPT_EXTENSIONS = (
    ".ash",
    ".bash",
    ".bat",
    ".cmd",
    ".js",
    ".mjs",
    ".pl",
    ".ps1",
    ".py",
    ".rb",
    ".sh",
    ".ts",
)
EXECUTABLE_EXTENSIONS = (
    ".bin",
    ".dll",
    ".dylib",
    ".elf",
    ".exe",
    ".ko",
    ".o",
    ".so",
)
ALWAYS_SCAN = {
    "vectorscan-runtime.tar.xz",
}


class FilescanClient:
    def __init__(self, api_key: str, base_url: str) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")

    def request(
        self,
        method: str,
        path: str,
        *,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, object]:
        url = f"{self.base_url}{path}"
        req_headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        if self.api_key:
            req_headers["X-Api-Key"] = self.api_key
        if headers:
            req_headers.update(headers)

        for attempt in range(1, RATE_LIMIT_RETRIES + 1):
            req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=180) as response:
                    body = response.read()
                    if not body:
                        return {}
                    return json.loads(body.decode("utf-8"))
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", errors="replace").strip()
                if exc.code == 429 and attempt < RATE_LIMIT_RETRIES:
                    retry_after = int(exc.headers.get("Retry-After", "30"))
                    print(f"Filescan rate limit reached; sleeping {retry_after}s.", flush=True)
                    time.sleep(retry_after)
                    continue
                if exc.code == 401:
                    raise RuntimeError(
                        "Filescan rejected the API key; check the FILESCAN_API_KEY secret"
                    ) from exc
                raise RuntimeError(f"Filescan HTTP {exc.code} for {path}: {body}") from exc
        raise RuntimeError(f"Filescan request to {path} exhausted its retries")

    def upload(self, path: Path, sha256: str) -> str:
        fields = {
            "description": f"route10-suricata-runner CI scan of {path.as_posix()}",
            "tags": "route10-suricata-runner|github-actions",
        }
        body, content_type = build_multipart_body(path, fields)
        payload = self.request(
            "POST",
            "/api/scan/file",
            data=body,
            headers={"Content-Type": content_type},
        )
        flow_id = payload.get("flow_id")
        if not flow_id:
            raise RuntimeError(f"Filescan did not return a flow id for {path}: {payload}")
        print(f"Filescan accepted {path} (sha256={sha256}) as flow {flow_id}", flush=True)
        return str(flow_id)

    def wait_for_report(
        self,
        flow_id: str,
        sha256: str,
        *,
        poll_seconds: int,
        max_polls: int,
    ) -> tuple[dict[str, object], dict[str, object]]:
        for attempt in range(1, max_polls + 1):
            payload = self.request(
                "GET",
                f"/api/scan/{urllib.parse.quote(flow_id)}/report?filter=finalVerdict",
            )
            report = select_report(payload, sha256)
            verdict, _, _ = report_verdict(report)
            if verdict:
                return payload, report
            if payload.get("allFinished") and report:
                raise RuntimeError(
                    "Filescan finished flow "
                    f"{flow_id} without a verdict: {summarize_report_state(report)}"
                )
            state = payload.get("state") or "queued"
            pause = payload.get("pollPause")
            print(
                f"Flow {flow_id} is {state}; poll {attempt}/{max_polls}.",
                flush=True,
            )
            time.sleep(pause if isinstance(pause, int) and pause > 0 else poll_seconds)
        raise RuntimeError(f"Timed out waiting for Filescan flow {flow_id}")


def build_multipart_body(path: Path, fields: dict[str, str]) -> tuple[bytes, str]:
    boundary = f"----route10-filescan-{uuid.uuid4().hex}"
    mime_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    parts: list[bytes] = []
    for name, value in fields.items():
        parts.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                f"{value}\r\n"
            ).encode("utf-8")
        )
    parts.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{path.name}"\r\n'
            f"Content-Type: {mime_type}\r\n\r\n"
        ).encode("utf-8")
        + path.read_bytes()
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def changed_files() -> list[Path]:
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    before = ""
    after = os.environ.get("GITHUB_SHA", "HEAD")
    if event_path and Path(event_path).is_file():
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
        before = event.get("before") or ""
        after = event.get("after") or after

    if before and set(before) != {"0"}:
        diff_range = f"{before}..{after}"
    else:
        diff_range = f"{after}~1..{after}"

    result = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMRT", diff_range],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
        return []
    return [Path(line.strip()) for line in result.stdout.splitlines() if line.strip()]


def risky_files() -> list[Path]:
    return [
        path
        for path in Path(".").rglob("*")
        if path.is_file() and ".git" not in path.parts and should_scan(path)
    ]


def release_files() -> list[Path]:
    candidates: list[Path] = []
    for name in ALWAYS_SCAN:
        path = Path(name)
        if path.is_file():
            candidates.append(path)
    for extension in ARCHIVE_EXTENSIONS:
        candidates.extend(Path(".").glob(f"*{extension}"))
    return sorted(set(candidates))


def should_scan(path: Path) -> bool:
    name = path.as_posix().lstrip("./")
    suffixes = "".join(path.suffixes).lower()
    suffix = path.suffix.lower()
    if name in ALWAYS_SCAN:
        return True
    if suffixes.endswith(ARCHIVE_EXTENSIONS):
        return True
    if suffix in SCRIPT_EXTENSIONS or suffix in EXECUTABLE_EXTENSIONS:
        return True
    try:
        with path.open("rb") as handle:
            prefix = handle.read(4)
        return prefix.startswith(b"#!") or prefix == b"\x7fELF"
    except OSError:
        return False


def selected_files(mode: str) -> list[Path]:
    if mode == "changed":
        paths = [path for path in changed_files() if path.is_file() and should_scan(path)]
    elif mode == "release":
        paths = release_files()
    elif mode == "all-risky":
        paths = risky_files()
    else:
        raise ValueError(f"Unknown scan mode: {mode}")
    return sorted(set(paths))


def flow_reports(payload: dict[str, object]) -> dict[str, dict[str, object]]:
    reports = payload.get("reports")
    if not isinstance(reports, dict):
        return {}
    return {
        str(report_id): report
        for report_id, report in reports.items()
        if isinstance(report, dict)
    }


def select_report(payload: dict[str, object], sha256: str) -> dict[str, object]:
    reports = flow_reports(payload)
    for report in reports.values():
        file_info = report.get("file")
        if isinstance(file_info, dict) and file_info.get("hash") == sha256:
            return report
    return next(iter(reports.values()), {})


def report_verdict(report: dict[str, object]) -> tuple[str, float, float]:
    final = report.get("finalVerdict")
    if not isinstance(final, dict):
        return "", 0.0, 0.0
    verdict = str(final.get("verdict") or "").strip().lower()
    try:
        threat_level = float(final.get("threatLevel") or 0)
    except (TypeError, ValueError):
        threat_level = 0.0
    try:
        confidence = float(final.get("confidence") or 0)
    except (TypeError, ValueError):
        confidence = 0.0
    return verdict, threat_level, confidence


def report_tags(report: dict[str, object]) -> list[str]:
    summary = report.get("sanitizedSummary")
    if isinstance(summary, dict):
        tags = summary.get("tags")
        if isinstance(tags, list) and tags:
            return [str(tag) for tag in tags]
    tags = report.get("allTags")
    if isinstance(tags, list) and tags:
        return [str(tag) for tag in tags]
    return []


def report_av_labels(report: dict[str, object]) -> list[str]:
    summary = report.get("sanitizedSummary")
    if not isinstance(summary, dict):
        return []
    labels = summary.get("avLabels")
    if isinstance(labels, list) and labels:
        return [str(label) for label in labels]
    return []


def summarize_report_state(report: dict[str, object]) -> str:
    if not report:
        return "no report was created (the file may have been rejected)"
    details = []
    for key in ("overallState", "errorStage", "error"):
        value = report.get(key)
        if value:
            details.append(f"{key}={value}")
    return ", ".join(details) or "no state reported"


def markdown_row(
    path: Path,
    sha256: str,
    verdict: str,
    threat_level: float,
    tags: list[str],
    report_id: str,
) -> str:
    tag_text = ", ".join(tags[:6]) or "-"
    return (
        f"| `{path.as_posix()}` | `{sha256[:12]}` | {verdict or 'n/a'} | "
        f"{threat_level:.2f} | {tag_text} | {report_id or '-'} |"
    )


def write_summary(rows: list[str]) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    with Path(summary_path).open("a", encoding="utf-8") as handle:
        handle.write("## Filescan scan\n\n")
        if not rows:
            handle.write("No matching files were selected for scanning.\n")
            return
        handle.write("| File | SHA-256 | Verdict | Threat level | Tags | Report |\n")
        handle.write("| --- | --- | --- | ---: | --- | --- |\n")
        for row in rows:
            handle.write(row + "\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("changed", "release", "all-risky"), required=True)
    parser.add_argument(
        "--max-files",
        type=int,
        default=int(os.environ.get("FILESCAN_MAX_FILES", "15")),
    )
    parser.add_argument(
        "--poll-seconds",
        type=int,
        default=int(os.environ.get("FILESCAN_POLL_SECONDS", str(DEFAULT_POLL_SECONDS))),
    )
    parser.add_argument(
        "--max-polls",
        type=int,
        default=int(os.environ.get("FILESCAN_MAX_POLLS", str(DEFAULT_MAX_POLLS))),
    )
    args = parser.parse_args()

    api_key = (os.environ.get("FILESCAN_API_KEY") or "").strip()
    if not api_key:
        print(
            "FILESCAN_API_KEY is not set; scanning anonymously. "
            "Anonymous scans produce public reports and get the lowest queue priority.",
            flush=True,
        )

    api_base = os.environ.get("FILESCAN_API_BASE", DEFAULT_API_BASE)
    fail_on_suspicious = os.environ.get("FILESCAN_FAIL_ON_SUSPICIOUS", "1") == "1"

    files = selected_files(args.mode)
    if len(files) > args.max_files:
        print(
            f"Selected {len(files)} files, which exceeds FILESCAN_MAX_FILES={args.max_files}.",
            file=sys.stderr,
        )
        return 2

    if not files:
        print("No matching files selected for Filescan scanning.")
        write_summary([])
        return 0

    client = FilescanClient(api_key, api_base)
    failures: list[tuple[str, list[str]]] = []
    rows: list[str] = []

    print(f"Filescan scan mode: {args.mode}")
    for path in files:
        sha256 = sha256_file(path)
        print(f"Scanning {path} ({path.stat().st_size} bytes, sha256={sha256})", flush=True)
        try:
            flow_id = client.upload(path, sha256)
            payload, report = client.wait_for_report(
                flow_id,
                sha256,
                poll_seconds=args.poll_seconds,
                max_polls=args.max_polls,
            )
        except RuntimeError as exc:
            failures.append((f"{path}: {exc}", []))
            continue

        verdict, threat_level, confidence = report_verdict(report)
        tags = report_tags(report)
        report_id = next(
            (
                report_key
                for report_key, entry in flow_reports(payload).items()
                if entry is report
            ),
            "",
        )
        rows.append(
            markdown_row(path, sha256, verdict, threat_level, tags, report_id)
        )
        print(
            f"{path}: verdict={verdict or 'none'}, threatLevel={threat_level:.2f}, "
            f"confidence={confidence:.2f}, tags={', '.join(tags) or '-'}",
            flush=True,
        )

        flagged = verdict in MALICIOUS_VERDICTS or (fail_on_suspicious and verdict in SUSPICIOUS_VERDICTS)
        if flagged:
            details = [f"flow: {flow_id}", f"report: {report_id or 'unknown'}"]
            if tags:
                details.append(f"tags: {', '.join(tags)}")
            details.extend(f"av: {label}" for label in report_av_labels(report))
            failures.append(
                (
                    f"{path}: verdict={verdict}, threatLevel={threat_level:.2f}, sha256={sha256}",
                    details,
                )
            )
        elif verdict not in SAFE_VERDICTS:
            failures.append(
                (
                    f"{path}: Filescan returned no usable verdict ({verdict or 'missing'}), "
                    f"sha256={sha256}",
                    [f"flow: {flow_id}", summarize_report_state(report)],
                )
            )

    write_summary(rows)
    if failures:
        print("Filescan findings:", file=sys.stderr)
        for failure, details in failures:
            print(f"- {failure}", file=sys.stderr)
            for detail in details:
                print(f"    {detail}", file=sys.stderr)
        return 1

    print("Filescan scan completed without malicious or suspicious verdicts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
