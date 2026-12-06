"""Non-root sudo ticket acquisition and refresh for privileged child utilities."""
from __future__ import annotations

import shutil
import subprocess
import threading


class SudoLease:
    """Acquire sudo credentials from the real terminal and keep the timestamp alive.

    NETRA itself remains an ordinary user process. The ticket is acquired before
    subprocesses are detached into their own process groups, so child utilities
    never need to prompt for a password without a controlling terminal.
    """

    def __init__(self, refresh_interval: float = 45.0):
        self.refresh_interval = max(10.0, float(refresh_interval))
        self.sudo = shutil.which("sudo")
        self.authenticated = False
        self.last_error = ""
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> tuple[bool, str]:
        if not self.sudo:
            self.last_error = "sudo не найден"
            return False, self.last_error
        try:
            result = subprocess.run(
                [self.sudo, "-v"],
                stdin=None,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=90,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            return False, self.last_error

        message = (result.stdout or "").strip()
        if result.returncode != 0:
            self.last_error = message or f"sudo -v завершился с кодом {result.returncode}"
            return False, self.last_error

        self.authenticated = True
        self._thread = threading.Thread(
            target=self._refresh_loop,
            name="netra-sudo-ticket",
            daemon=True,
        )
        self._thread.start()
        return True, message

    def _refresh_loop(self) -> None:
        assert self.sudo is not None
        while not self._stop.wait(self.refresh_interval):
            try:
                result = subprocess.run(
                    [self.sudo, "-n", "-v"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    errors="replace",
                    timeout=10,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                self.last_error = f"{type(exc).__name__}: {exc}"
                return
            if result.returncode != 0:
                self.last_error = (result.stdout or "").strip() or (
                    f"sudo -n -v завершился с кодом {result.returncode}"
                )
                return

    def close(self) -> str:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        return self.last_error
