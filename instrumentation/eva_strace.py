import asyncio
import re
import threading

import psutil
import subprocess


def __test_prelude(line):
    match = re.match(r'strace: Process \d+ attached', line)
    if match is None:
        return False
    return True


def __test_read(line):
    _read_fmt_s = r'(read)\((\d+), "[(\\x\d+)]+", (\d+)\).+'
    match = re.match(_read_fmt_s, line)
    if match is None:
        print("match is none")
        input()
        return False
    if match is not None:
        print("match found")
        input()
        read_bytes = match.group(1)
        print(read_bytes)
        return True


def __mismatch(line):
    print(f"ERROR: unrecognized {line}")
    return True


def _format_stream(line):
    _fmt_fkts = [__test_prelude, __test_read, __mismatch]
    for f in _fmt_fkts:
        res = f(line)
        if res:
            break;


def _receive_stream(stream, label):
    """Reads a stream line-by-line and reacts to output."""
    for line in iter(stream.readline, ''):
        # print(f"[{label}] {line.strip()}")
        _format_stream(line)


async def _spawn_strace_process(pid):
    args = f"strace -p {pid} -e trace=sendto,recvfrom,read,write -xx -s 65535".split(" ")
    # args = ["ping", "-c", "4", "google.com"],
    try:
        process = subprocess.Popen(
            args,
            # stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True  # Ensures output is returned as text, not bytes
        )
        print(f"logging strace for {pid}")

        # Run readers in separate threads
        stderr_thread = threading.Thread(target=_receive_stream, args=(process.stderr, "STDERR"))
        # stdout_thread = threading.Thread(target=_read_stream, args=(process.stdout, "STDOUT"))

        # stdout_thread.start()
        stderr_thread.start()

        while process.poll() is None:
            # Wait for process to finish
            await asyncio.sleep(1)
        stdout_thread.join()
        stderr_thread.join()
        #
        # # Read output line by line as it arrives
        # for line in iter(process.stdout.readline, ''):
        #     print(f"Got output: {line.strip()}")  # React to each line
    finally:
        print(f"finished logging strace for {pid}, {process.returncode}")
        process.stdout.close()  # Ensure we close the stream
        process.wait()  # Wait for process to finish


async def do_strace(process: psutil.Process):
    print("debug strace")
    await _spawn_strace_process(process.pid)
