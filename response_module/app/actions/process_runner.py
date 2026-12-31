"""Fixed argv only, with bounded output and execution time; shell is never enabled."""

import os
import subprocess
import threading

from app.errors import AdapterError


def run_bounded(argv, input_text, timeout, maximum=262144):
    env = {"PATH": os.defpath, "LANG": "C.UTF-8"}
    if "SystemRoot" in os.environ:
        env["SystemRoot"] = os.environ["SystemRoot"]
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                shell=False, env=env)
    except OSError as exc:
        raise AdapterError("Cannot start configured adapter executable") from exc
    output, errors = bytearray(), bytearray()
    exceeded = threading.Event()

    def reader(stream, buffer):
        try:
            while chunk := stream.read(4096):
                if len(buffer) + len(chunk) > maximum:
                    exceeded.set()
                    proc.kill()
                    break
                buffer.extend(chunk)
        finally:
            stream.close()

    write_failed = threading.Event()

    def writer():
        try:
            proc.stdin.write(input_text.encode())
        except (OSError, ValueError):
            write_failed.set()
        finally:
            try:
                proc.stdin.close()
            except (OSError, ValueError):
                write_failed.set()

    threads = [threading.Thread(target=reader, args=(proc.stdout, output), daemon=True),
               threading.Thread(target=reader, args=(proc.stderr, errors), daemon=True),
               threading.Thread(target=writer, daemon=True)]
    for thread in threads:
        thread.start()
    try:
        proc.wait(timeout=timeout)
    except (subprocess.TimeoutExpired, BrokenPipeError) as exc:
        proc.kill()
        proc.wait()
        raise AdapterError("Adapter timed out or closed its input early; inspect its state") from exc
    finally:
        for thread in threads:
            thread.join(timeout=1)
    if exceeded.is_set() or any(thread.is_alive() for thread in threads):
        raise AdapterError("Adapter output exceeded bounds or a child retained the output pipes")
    if write_failed.is_set():
        raise AdapterError("Adapter closed input before consuming its request")
    if proc.returncode != 0:
        # Do not leak arbitrary adapter stderr (which can contain tokens).
        raise AdapterError(f"Adapter exited with status {proc.returncode}; inspect adapter diagnostics locally")
    try:
        return output.decode("utf-8")
    except UnicodeError as exc:
        raise AdapterError("Adapter output must be UTF-8") from exc
