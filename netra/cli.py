from __future__ import annotations

import argparse
import datetime as dt
import shutil
import sys
from pathlib import Path

from .core.fieldrun import VERSION, Report, run_field_session


def create_run_dir(base: Path | None = None) -> Path:
    """Create a visible run directory; the session writes only two final artifacts."""
    root = (
        base
        or Path(__import__("os").environ.get(
            "NETRA_OUTPUT_DIR", Path.home() / "NETRA_Results"
        ))
    ).expanduser()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = dt.datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    target = root / f"NETRA_{stamp}"
    suffix = 1
    while target.exists():
        target = root / f"NETRA_{stamp}_{suffix:02d}"
        suffix += 1
    target.mkdir(mode=0o700)
    return target


def banner() -> None:
    print(
        "\033[96m\033[1m"
        "╔══════════════════════════════════════════════════════════════════════╗\n"
        "║  NETRA  //  FIELD NETWORK OBSERVATORY                               ║\n"
        "║  CAPTURE  /  DPI  /  ASSET DISCOVERY  /  SERVICE AUDIT               ║\n"
        f"║  TERMINAL CONTROL PLANE  ·  v{VERSION:<8}                              ║\n"
        "╚══════════════════════════════════════════════════════════════════════╝"
        "\033[0m"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="netra",
        description="NETRA — automated local network observation and assessment",
    )
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--interface", default="auto", help="interface name; default: auto")
    parser.add_argument("--duration-minutes", type=int, default=5)
    parser.add_argument("--target", default=None, help="optional private/link-local IPv4 CIDR override")
    parser.add_argument("--monitor", action="store_true", help="use passive Wi-Fi monitor mode")
    args = parser.parse_args(argv)

    if args.duration_minutes < 1 or args.duration_minutes > 1440:
        parser.error("--duration-minutes must be between 1 and 1440")
    if not sys.stdin.isatty():
        parser.error("NETRA requires an interactive terminal (TTY).")

    banner()
    run_dir = create_run_dir(args.output_dir)
    report_path = run_dir / "report.txt"
    report = Report(report_path)
    print(f"\033[96m[SESSION]\033[0m {run_dir}")
    print(f"\033[96m[REPORT]\033[0m  {report_path}")
    print(f"\033[96m[PCAPNG]\033[0m  {run_dir / 'traffic_capture.pcapng'}")
    result = 1
    try:
        result = run_field_session(
            report,
            run_dir,
            interface_arg=args.interface,
            duration_minutes=args.duration_minutes,
            monitor=args.monitor,
            target_arg=args.target,
        )
    except KeyboardInterrupt:
        report.write("INTERRUPTED BY OPERATOR (Ctrl+C).")
        result = 130
    except Exception as exc:
        report.write(f"UNHANDLED ERROR: {type(exc).__name__}: {exc}")
        result = 1
    finally:
        report.close()
        allowed = {"report.txt", "traffic_capture.pcapng"}
        # The session folder is new and private. Remove any unexpected sidecar
        # produced by an external tool so the user receives only the two artifacts.
        for item in run_dir.iterdir():
            if item.name in allowed:
                continue
            if item.is_dir():
                shutil.rmtree(item, ignore_errors=True)
            else:
                item.unlink(missing_ok=True)

    capture_path = run_dir / "traffic_capture.pcapng"
    print("\n\033[92mNETRA session completed.\033[0m")
    print(f"Report: {report_path}")
    if capture_path.exists():
        print(f"PCAPNG: {capture_path} ({capture_path.stat().st_size:,} bytes)")
    else:
        print("PCAPNG: not created (capture was skipped or failed).")
    print("Session directory contains no tool-debug sidecar files.")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
