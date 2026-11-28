#!/usr/bin/env python3
"""Scan selected repository files with Filescan.io.

Filescan runs a sample through a sandbox and returns one aggregated verdict,
instead of the per-vendor signatures VirusTotal reports. Archives are expanded,
so a flow produces one report per extracted file; the gate fails on the worst
verdict in the flow and waits until the flow finishes before deciding. The
script has no third-party dependencies.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import os
import re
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
VERDICT_SEVERITY = {
    "no_threat": 0,
    "benign": 0,
    "informational": 1,
    "unknown": 2,
    "suspicious": 3,
    "likely_malicious": 4,
    "malicious": 5,
}
HARMFUL_VERDICTS = MALICIOUS_VERDICTS | SUSPICIOUS_VERDICTS
DEFAULT_POLL_SECONDS = 15
DEFAULT_MAX_POLLS = 60
RATE_LIMIT_RETRIES = 3

# Known false positives, keyed by the file name Filescan reports and the YARA
# rule that matched. The aarch64 Suricata 8.0.8 binary built from OISF tag
# suricata-8.0.8 contains no SpyEye or banker strings and Filescan's own OSINT
# group reports NO_THREAT, but "potential_banker" (SpyEye X.Y memory) matches a
# byte pattern in the 11 MB static binary. Only these exact rules on these exact
# files are ignored; any other rule or AV label still fails the gate.
ALLOWED_YARA_RULES = {
    "suricata": {"potential_banker"},
}
YARA_RULE_RE = re.compile(r'Matched YARA rule "([^"]+)"')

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

    def wait_for_flow(
        self,
        flow_id: str,
        *,
        poll_seconds: int,
        max_polls: int,
    ) -> dict[str, object]:
        """Return the flow once every scan step is done.

        A report appears as soon as the first extracted file is analysed, so the
        first verdict is not the flow's verdict: wait for ``allFinished`` (or
        for every report to finish its scan steps) before evaluating anything.
        """
        path = (
            f"/api/scan/{urllib.parse.quote(flow_id)}/report"
            "?filter=general&filter=finalVerdict&filter=allTags&filter=allSignalGroups"
        )
        for attempt in range(1, max_polls + 1):
            payload = self.request("GET", path)
            reports = flow_reports(payload)
            finished = payload.get("allFinished") or payload.get("state") == "finished"
            steps_done = bool(reports) and all(
                report.get("allScanStepsDone") for report in reports.values()
            )
            if finished or steps_done:
                return payload
            state = payload.get("state") or "queued"
            pause = payload.get("pollPause")
            print(
                f"Flow {flow_id} is {state} with {len(reports)} report(s); "
                f"poll {attempt}/{max_polls}.",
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


def tag_names(report: dict[str, object]) -> list[str]:
    names: list[str] = []
    for entry in report.get("allTags") or []:
        if isinstance(entry, str):
            names.append(entry)
        elif isinstance(entry, dict):
            tag = entry.get("tag")
            if isinstance(tag, dict) and tag.get("name"):
                names.append(str(tag["name"]))
            elif entry.get("name"):
                names.append(str(entry["name"]))
    summary = report.get("sanitizedSummary")
    if isinstance(summary, dict):
        for entry in summary.get("tags") or []:
            if isinstance(entry, str):
                names.append(entry)
    unique: list[str] = []
    for name in names:
        if name not in unique:
            unique.append(name)
    return unique


def report_signals(report: dict[str, object]) -> list[dict[str, object]]:
    signals: list[dict[str, object]] = []
    for group in report.get("allSignalGroups") or []:
        if not isinstance(group, dict):
            continue
        description = group.get("description")
        if not description:
            continue
        verdict = group.get("verdict")
        label = verdict.get("verdict") if isinstance(verdict, dict) else None
        readable = [
            str(entry["signalReadable"])
            for entry in group.get("signals") or []
            if isinstance(entry, dict) and entry.get("signalReadable")
        ]
        signals.append(
            {
                "group": str(description),
                "verdict": str(label or "").lower(),
                "readable": readable,
            }
        )
    return signals


def allowed_rules(row: dict[str, object]) -> list[str]:
    """Return the allowlisted YARA rules if they are the only reason for a flag."""
    file_rules = ALLOWED_YARA_RULES.get(Path(str(row["name"])).name, set())
    if not file_rules or row["av_labels"]:
        return []
    allowed: list[str] = []
    for signal in row["signals"]:
        if signal["verdict"] not in HARMFUL_VERDICTS:
            continue
        readable = signal["readable"]
        if not readable:
            return []
        for line in readable:
            match = YARA_RULE_RE.search(line)
            if not match or match.group(1) not in file_rules:
                return []
            allowed.append(match.group(1))
    return allowed


def effective_verdict(row: dict[str, object]) -> str:
    return "no_threat" if row.get("allowed") else str(row["verdict"])


def report_av_labels(report: dict[str, object]) -> list[str]:
    summary = report.get("sanitizedSummary")
    if not isinstance(summary, dict):
        return []
    labels = summary.get("avLabels")
    if isinstance(labels, list) and labels:
        return [str(label) for label in labels]
    return []


def verdict_rows(payload: dict[str, object]) -> list[dict[str, object]]:
    """Flatten every report in the flow, plus the archive verdict, into rows."""
    rows: list[dict[str, object]] = []
    for report_id, report in flow_reports(payload).items():
        file_info = report.get("file")
        name = (
            str(file_info.get("name"))
            if isinstance(file_info, dict) and file_info.get("name")
            else "extracted file"
        )
        digest = (
            str(file_info.get("hash"))
            if isinstance(file_info, dict) and file_info.get("hash")
            else ""
        )
        verdict, threat_level, confidence = report_verdict(report)
        row = {
            "name": name,
            "sha256": digest,
            "verdict": verdict,
            "threat_level": threat_level,
            "confidence": confidence,
            "report_id": report_id,
            "tags": tag_names(report),
            "signals": report_signals(report),
            "av_labels": report_av_labels(report),
        }
        row["allowed"] = allowed_rules(row) if verdict in HARMFUL_VERDICTS else []
        rows.append(row)

    archive = payload.get("sourceArchive")
    if isinstance(archive, dict) and archive.get("verdict"):
        rows.append(
            {
                "name": str(archive.get("name") or "uploaded file"),
                "sha256": str(archive.get("sha256") or ""),
                "verdict": str(archive.get("verdict")).strip().lower(),
                "threat_level": 0.0,
                "confidence": 0.0,
                "report_id": "",
                "tags": tag_names({"allTags": archive.get("tags")}),
                "signals": [],
                "av_labels": [],
                "allowed": [],
            }
        )
    return rows


def worst_row(rows: list[dict[str, object]]) -> dict[str, object]:
    return max(
        rows,
        key=lambda row: VERDICT_SEVERITY.get(effective_verdict(row), 0),
    )


def markdown_row(row: dict[str, object]) -> str:
    tags = ", ".join(list(row["tags"])[:4]) or "-"
    signals = row["signals"]
    signal_text = signals[0]["group"] if signals else "-"
    verdict = str(row["verdict"]) or "n/a"
    if row.get("allowed"):
        verdict += f" (allowlisted: {', '.join(row['allowed'])})"
    return (
        f"| `{row['name']}` | {verdict} | {float(row['threat_level']):.2f} | "
        f"{signal_text} | {tags} |"
    )


def write_summary(heading: str, rows: list[str]) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    with Path(summary_path).open("a", encoding="utf-8") as handle:
        handle.write(f"## {heading}\n\n")
        if not rows:
            handle.write("No matching files were selected for scanning.\n")
            return
        handle.write("| File | Verdict | Threat level | Top signal | Tags |\n")
        handle.write("| --- | --- | ---: | --- | --- |\n")
        for row in rows:
            handle.write(row + "\n")


def report_failure(
    path: Path,
    sha256: str,
    flow_id: str,
    row: dict[str, object],
    reason: str,
) -> tuple[str, list[str]]:
    details = [
        f"verdict={row['verdict'] or 'missing'}, threatLevel={float(row['threat_level']):.2f}",
        f"flow: {flow_id}",
        f"report: {row['report_id'] or 'unknown'}",
    ]
    for signal in row["signals"]:
        details.append(f"signal: {signal['group']} ({signal['verdict'] or 'n/a'})")
        details.extend(f"  {line}" for line in signal["readable"])
    details.extend(f"av: {label}" for label in row["av_labels"])
    return (
        f"{path}: {reason} ({row['name']}), sha256={sha256}",
        details,
    )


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
        write_summary("Filescan scan", [])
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
            payload = client.wait_for_flow(
                flow_id,
                poll_seconds=args.poll_seconds,
                max_polls=args.max_polls,
            )
        except RuntimeError as exc:
            failures.append((f"{path}: {exc}", []))
            continue

        report_rows = verdict_rows(payload)
        if not report_rows:
            failures.append(
                (f"{path}: Filescan returned no report (flow {flow_id})", [])
            )
            continue

        rows.extend(markdown_row(row) for row in report_rows)
        for row in report_rows:
            tags = ", ".join(list(row["tags"])[:6]) or "-"
            print(
                f"  {row['name']}: verdict={row['verdict'] or 'none'}, "
                f"threatLevel={float(row['threat_level']):.2f}, "
                f"confidence={float(row['confidence']):.2f}, tags={tags}",
                flush=True,
            )
            if row.get("allowed"):
                print(
                    f"  {row['name']}: ignoring known false-positive YARA rule "
                    f"{', '.join(row['allowed'])}",
                    flush=True,
                )

        worst = worst_row(report_rows)
        verdict = effective_verdict(worst)
        if verdict in MALICIOUS_VERDICTS:
            failures.append(report_failure(path, sha256, flow_id, worst, "malicious verdict"))
        elif verdict in SUSPICIOUS_VERDICTS and fail_on_suspicious:
            failures.append(report_failure(path, sha256, flow_id, worst, "suspicious verdict"))
        elif all(effective_verdict(row) not in SAFE_VERDICTS | HARMFUL_VERDICTS for row in report_rows):
            failures.append(
                report_failure(
                    path,
                    sha256,
                    flow_id,
                    worst,
                    "no usable verdict for any file in the flow",
                )
            )
        elif verdict not in SAFE_VERDICTS:
            print(
                f"  {path}: worst verdict is {verdict or 'missing'} "
                f"({worst['name']}); recorded as a warning because other files in "
                "the flow were analysed.",
                flush=True,
            )

    write_summary("Filescan scan", rows)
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
