#!/usr/bin/env python3
"""CI-only pseudo-terminal driver for the real interactive installer.

Answers are read from stdin and sent only after the corresponding prompt is
observed, so hidden password prompts have already disabled terminal echo.
The complete terminal transcript is written to --log without printing it.
"""
from __future__ import annotations

import argparse
import errno
import fcntl
import os
import pty
import select
import struct
import sys
import termios
import time


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", required=True)
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--expect", action="append", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("pty driver: missing command", file=sys.stderr)
        return 2
    answers = [line.rstrip(b"\r\n") for line in sys.stdin.buffer.readlines()]
    if len(answers) < len(args.expect):
        print("pty driver: not enough answer lines on stdin", file=sys.stderr)
        return 2

    pid, master = pty.fork()
    if pid == 0:
        try:
            os.execvp(command[0], command)
        except OSError:
            os._exit(127)

    try:
        fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 140, 0, 0))
        output = bytearray()
        next_expect = 0
        reaped_status = None
        deadline = time.monotonic() + args.timeout
        with open(args.log, "wb") as log_file:
            os.chmod(args.log, 0o600)
            while True:
                readable, _, _ = select.select([master], [], [], 0.1)
                if readable:
                    try:
                        chunk = os.read(master, 8192)
                    except OSError as exc:
                        if exc.errno == errno.EIO:
                            chunk = b""
                        else:
                            raise
                    if chunk:
                        output.extend(chunk)
                        log_file.write(chunk)
                        log_file.flush()
                        text = output.decode("utf-8", "replace")
                        while next_expect < len(args.expect) and args.expect[next_expect] in text:
                            os.write(master, answers[next_expect] + b"\n")
                            next_expect += 1
                    else:
                        break
                finished, _status = os.waitpid(pid, os.WNOHANG)
                if finished == pid:
                    reaped_status = _status
                    # Drain any bytes written just before exit.
                    while True:
                        ready, _, _ = select.select([master], [], [], 0)
                        if not ready:
                            break
                        try:
                            chunk = os.read(master, 8192)
                        except OSError as exc:
                            if exc.errno == errno.EIO:
                                break
                            raise
                        if not chunk:
                            break
                        output.extend(chunk)
                        log_file.write(chunk)
                    break
                if time.monotonic() > deadline:
                    try:
                        os.kill(pid, 9)
                    except ProcessLookupError:
                        pass
                    try:
                        os.waitpid(pid, 0)
                    except ChildProcessError:
                        pass
                    print("pty driver: timed out waiting for installer", file=sys.stderr)
                    return 124
        if next_expect != len(args.expect):
            print(f"pty driver: only saw {next_expect}/{len(args.expect)} prompts", file=sys.stderr)
            return 125
        if reaped_status is not None:
            status = reaped_status
        else:
            _, status = os.waitpid(pid, 0)
        if os.WIFEXITED(status):
            return os.WEXITSTATUS(status)
        if os.WIFSIGNALED(status):
            return 128 + os.WTERMSIG(status)
        return 1
    finally:
        try:
            os.close(master)
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
