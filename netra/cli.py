from __future__ import annotations

import datetime as dt
import shutil
import sys
import traceback
from pathlib import Path

from .core.fieldrun import VERSION, Report, run_field_session


def create_run_dir(base: Path) -> Path:
    """Create a private run directory under the operator-selected results root."""
    root = base.expanduser()
    if not root.is_absolute():
        raise ValueError("Путь к результатам должен быть абсолютным.")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not root.is_dir():
        raise ValueError(f"Путь не является каталогом: {root}")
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
        "\\033[92m"
        "╔══════════════════════════════════════════════════════════════════════╗\\n"
        "║  N E T R A  //  NETWORK INTELLIGENCE GRID                           ║\\n"
        "║  [ CAPTURE ] [ DPI ] [ ASSET MAP ] [ FULL PORT AUDIT ]               ║\\n"
        f"║  CYBER OPERATIONS CONSOLE  ·  v{VERSION:<8}                              ║\\n"
        "╚══════════════════════════════════════════════════════════════════════╝"
        "\033[0m"
    )


def prompt_output_root() -> Path:
    while True:
        try:
            raw = input("Абсолютный путь к папке для результатов NETRA: ").strip()
        except EOFError as exc:
            raise RuntimeError("Ввод пути к результатам не получен.") from exc
        if not raw:
            print("Пустое значение недопустимо. Укажите путь явно.")
            continue
        path = Path(raw).expanduser()
        if not path.is_absolute():
            print("Укажите абсолютный путь к каталогу результатов.")
            continue
        if path.exists() and not path.is_dir():
            print("Указанный путь существует, но не является каталогом.")
            continue
        try:
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as exc:
            print(f"Не удалось создать каталог: {exc}")
            continue
        return path


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    if arguments:
        print(
            "NETRA не принимает аргументы командной строки. Запустите: netra",
            file=sys.stderr,
        )
        return 2
    if not sys.stdin.isatty():
        print("NETRA requires an interactive terminal (TTY).", file=sys.stderr)
        return 2

    banner()
    run_dir: Path | None = None
    report: Report | None = None
    result = 1
    try:
        output_root = prompt_output_root()
        run_dir = create_run_dir(output_root)
        report_path = run_dir / "report.txt"
        report = Report(report_path)
        print(f"\033[96m[SESSION]\033[0m {run_dir}")
        print(f"\033[96m[REPORT]\033[0m  {report_path}")
        print(f"\033[96m[PCAPNG]\033[0m  {run_dir / 'traffic_capture.pcapng'}")
        report.write(f"Operator-selected results root: {output_root}")
        result = run_field_session(report, run_dir)
    except KeyboardInterrupt:
        if report is not None:
            report.write("INTERRUPTED BY OPERATOR (Ctrl+C).")
        print("\nNETRA interrupted.")
        result = 130
    except Exception as exc:
        trace = traceback.format_exc()
        if report is not None:
            report.write(f"UNHANDLED ERROR: {type(exc).__name__}: {exc}")
            report.write("ПОЛНЫЙ PYTHON TRACEBACK:")
            report.write(trace)
        print(f"NETRA error: {type(exc).__name__}: {exc}", file=sys.stderr)
        print(trace, file=sys.stderr)
        result = 1
    finally:
        if report is not None:
            report.close()
        if run_dir is not None:
            allowed = {"report.txt", "traffic_capture.pcapng", "network_map.html"}
            for item in run_dir.iterdir():
                if item.name in allowed:
                    continue
                if item.is_dir():
                    shutil.rmtree(item, ignore_errors=True)
                else:
                    item.unlink(missing_ok=True)

    if run_dir is None:
        return result

    capture_path = run_dir / "traffic_capture.pcapng"
    print("\n\033[92mNETRA session completed.\033[0m")
    print(f"Report: {run_dir / 'report.txt'}")
    dashboard_path = run_dir / "network_map.html"
    if dashboard_path.exists():
        print(f"\\033[96mDashboard: {dashboard_path}\\033[0m")
    if capture_path.exists():
        print(f"PCAPNG: {capture_path} ({capture_path.stat().st_size:,} bytes)")
    else:
        print("PCAPNG: not created (capture was skipped or failed).")
    print("Session directory contains no tool-debug sidecar files.")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
