"""Process runner used by every engine.

Executes tools as subprocesses with:

- argv lists (never shell concatenation -> no command injection)
- hard timeouts
- cancellation of the whole process group
- live output capture to a per-scan output file (also tailed for logs)
- concurrency limiting handled by the scheduler (one runner per engine)
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import List, Optional

from ..config import get_config


class CancelledError(Exception):
    pass


class TimeoutError_(Exception):
    pass


class ProcessResult:
    def __init__(self, exit_code: Optional[int], timed_out: bool,
                 cancelled: bool, duration: float, output_file: Optional[Path],
                 stdout_tail: str, stderr: str):
        self.exit_code = exit_code
        self.timed_out = timed_out
        self.cancelled = cancelled
        self.duration = duration
        self.output_file = output_file
        self.stdout_tail = stdout_tail
        self.stderr = stderr


def run_process(args: List[str],
                timeout: Optional[int] = None,
                cancel_event: Optional[threading.Event] = None,
                cwd: Optional[str] = None,
                output_dir: Optional[Path] = None,
                output_name: Optional[str] = None,
                env: Optional[dict] = None,
                log_line: Optional[callable] = None) -> ProcessResult:
    """Run ``args`` with a hard timeout and cooperative cancellation.

    ``log_line(text)`` is invoked for each output line as it arrives so the
    orchestrator can stream engine logs to the UI in real time.
    """
    cfg = get_config()
    timeout = timeout or cfg.default_timeout
    output_dir = output_dir or cfg.work_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    output_name = output_name or f"proc_{int(time.time()*1000)}"
    out_file = output_dir / f"{output_name}.out.log"
    err_file = output_dir / f"{output_name}.err.log"

    merged_env = dict(os.environ)
    if env:
        merged_env.update(env)
    # Drop empty values: tools must not see an empty API token as "set"
    # (e.g. an empty WPSCAN_API_TOKEN from .env breaks wpscan's API check).
    merged_env = {k: v for k, v in merged_env.items() if v != ""}

    started = time.time()
    proc = None
    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            cwd=cwd,
            env=merged_env,
            start_new_session=True,   # own process group -> clean kill
            bufsize=1,
            text=True,
        )
    except FileNotFoundError:
        raise
    except Exception as e:
        raise RuntimeError(f"Failed to start process: {e}") from e

    stdout_lines: List[str] = []
    stderr_chunks: List[str] = []

    def _pump(stream, sink, log, fh):
        for line in stream:
            line = line.rstrip("\n")
            sink.append(line)
            if fh is not None:
                fh.write(line + "\n")
                fh.flush()
            if log and line:
                try:
                    log(line)
                except Exception:
                    pass

    out_fh = open(out_file, "w", encoding="utf-8", errors="replace")
    err_fh = open(err_file, "w", encoding="utf-8", errors="replace")
    t_out = threading.Thread(target=_pump, args=(proc.stdout, stdout_lines, log_line, out_fh), daemon=True)
    t_err = threading.Thread(target=_pump, args=(proc.stderr, stderr_chunks, log_line, err_fh), daemon=True)
    t_out.start()
    t_err.start()

    exit_code: Optional[int] = None
    timed_out = False
    cancelled = False
    deadline = started + (timeout or 0)
    try:
        while True:
            now = time.time()
            if now >= deadline:
                timed_out = True
                _kill(proc)
                try:
                    exit_code = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    exit_code = None
                break
            # wait in short slices so cancel_event is noticed promptly
            # (a single long wait would ignore cancel until the timeout)
            try:
                exit_code = proc.wait(timeout=min(0.5, deadline - now))
                break
            except subprocess.TimeoutExpired:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    _kill(proc)
                    try:
                        exit_code = proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        exit_code = None
                    break
    except Exception:
        pass

    if cancel_event is not None and cancel_event.is_set() and not timed_out:
        cancelled = True
        _kill(proc)
        try:
            exit_code = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            exit_code = None

    t_out.join(timeout=5)
    t_err.join(timeout=5)
    out_fh.close()
    err_fh.close()
    try:
        proc.stdout.close()
        proc.stderr.close()
    except Exception:
        pass

    duration = time.time() - started
    return ProcessResult(
        exit_code=exit_code,
        timed_out=timed_out,
        cancelled=cancelled,
        duration=duration,
        output_file=out_file,
        stdout_tail="\n".join(stdout_lines[-200:]),
        stderr="\n".join(stderr_chunks[-200:]),
    )


def _kill(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except Exception:
        try:
            proc.terminate()
        except Exception:
            pass
    def _nuke():
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    threading.Timer(2.0, _nuke).start()
