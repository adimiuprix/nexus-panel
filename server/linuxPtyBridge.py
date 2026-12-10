#!/usr/bin/env python3
"""
NEXUS Panel Linux PTY Bridge
Bridges a real Linux pseudo-terminal (pty.openpty) to Node.js over JSON lines.
"""
import base64
import errno
import fcntl
import json
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import termios


def set_winsize(fd: int, rows: int, cols: int) -> None:
    safe_rows = max(4, min(200, int(rows)))
    safe_cols = max(10, min(400, int(cols)))
    winsize = struct.pack("HHHH", safe_rows, safe_cols, 0, 0)
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
    except OSError:
        pass


def emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def send_fg_signal(master_fd: int, proc: subprocess.Popen, sig: int) -> None:
    try:
        pgrp = os.tcgetpgrp(master_fd)
        if pgrp > 0:
            os.killpg(pgrp, sig)
            return
    except OSError:
        pass
    try:
        os.killpg(proc.pid, sig)
    except OSError:
        try:
            proc.send_signal(sig)
        except OSError:
            pass


def main() -> int:
    if len(sys.argv) < 5:
        emit({"type": "error", "message": "Usage: linuxPtyBridge.py <shell> <cwd> <cols> <rows>"})
        return 1

    shell_path = sys.argv[1]
    cwd = sys.argv[2]
    cols = int(sys.argv[3])
    rows = int(sys.argv[4])

    master_fd, slave_fd = pty.openpty()
    set_winsize(master_fd, rows, cols)
    set_winsize(slave_fd, rows, cols)

    def preexec() -> None:
        os.setsid()
        try:
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
        except OSError:
            pass

    shell_args = [shell_path, "-i"]
    try:
        proc = subprocess.Popen(
            shell_args,
            cwd=cwd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            preexec_fn=preexec,
            close_fds=True,
        )
    except Exception as exc:
        os.close(master_fd)
        os.close(slave_fd)
        emit({"type": "error", "message": str(exc)})
        return 1

    os.close(slave_fd)
    emit({"type": "ready", "pid": proc.pid})

    stdin_fd = sys.stdin.fileno()
    os.set_blocking(master_fd, False)
    os.set_blocking(stdin_fd, False)

    stdin_buf = b""
    stdin_open = True
    closing = False

    sig_map = {
        "SIGINT": signal.SIGINT,
        "SIGTERM": signal.SIGTERM,
        "SIGHUP": signal.SIGHUP,
    }

    try:
        while not closing:
            watch_fds = [master_fd]
            if stdin_open:
                watch_fds.append(stdin_fd)

            try:
                readable, _, _ = select.select(watch_fds, [], [], 0.5)
            except InterruptedError:
                continue

            if master_fd in readable:
                while True:
                    try:
                        chunk = os.read(master_fd, 8192)
                    except BlockingIOError:
                        break
                    except OSError as exc:
                        if exc.errno in (errno.EIO, errno.EBADF):
                            chunk = b""
                        else:
                            raise
                    if not chunk:
                        closing = True
                        break
                    emit({
                        "type": "output",
                        "data": base64.b64encode(chunk).decode("ascii"),
                    })

            if stdin_open and stdin_fd in readable:
                while True:
                    try:
                        raw = os.read(stdin_fd, 8192)
                    except BlockingIOError:
                        break
                    except OSError:
                        raw = b""
                    if not raw:
                        stdin_open = False
                        closing = True
                        break
                    stdin_buf += raw

                while b"\n" in stdin_buf:
                    line_bytes, stdin_buf = stdin_buf.split(b"\n", 1)
                    line = line_bytes.decode("utf-8", "replace").strip()
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except json.JSONDecodeError:
                        continue

                    mtype = msg.get("type")
                    if mtype == "input":
                        b64 = msg.get("data", "")
                        if isinstance(b64, str) and b64:
                            try:
                                payload = base64.b64decode(b64)
                                view = memoryview(payload)
                                while len(view) > 0:
                                    try:
                                        written = os.write(master_fd, view)
                                        view = view[written:]
                                    except BlockingIOError:
                                        select.select([], [master_fd], [], 0.2)
                            except OSError:
                                closing = True
                    elif mtype == "resize":
                        set_winsize(master_fd, msg.get("rows", 32), msg.get("cols", 120))
                        send_fg_signal(master_fd, proc, signal.SIGWINCH)
                    elif mtype == "signal":
                        sig_name = str(msg.get("sig", "SIGINT")).upper()
                        if sig_name in sig_map:
                            send_fg_signal(master_fd, proc, sig_map[sig_name])
                    elif mtype == "close":
                        closing = True
                        break

            if proc.poll() is not None and master_fd not in readable:
                # Drain any remaining PTY output before exiting
                while True:
                    try:
                        chunk = os.read(master_fd, 8192)
                        if not chunk:
                            break
                        emit({
                            "type": "output",
                            "data": base64.b64encode(chunk).decode("ascii"),
                        })
                    except OSError:
                        break
                break
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc.poll() is None:
            send_fg_signal(master_fd, proc, signal.SIGHUP)
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                send_fg_signal(master_fd, proc, signal.SIGKILL)
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
        code = proc.returncode if proc.returncode is not None else 0
        emit({"type": "exit", "code": code})

    return 0


if __name__ == "__main__":
    sys.exit(main())
