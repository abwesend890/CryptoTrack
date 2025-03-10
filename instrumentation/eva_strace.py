import asyncio
import re
import threading

import psutil
import subprocess

from utils.helpers import C_GREEN, C_END, C_FAIL, C_WARNING


def __test_prelude(line):
    match = re.match(r'strace: Process \d+ attached', line)
    if match is None:
        return False
    return True


file_descriptors = dict()


def __parse_sendto(line):
    _sendto_fmt_s = r'^sendto\((\d+),.*\) = \d+$'
    match = re.match(_sendto_fmt_s, line)
    if match is None:
        raise Exception(f"failed to parse sendto for {line}")

    socketfd = match.group(1)
    file_descriptors[int(socketfd)] = "sendto"


def __parse_recvfrom(line):
    _recvfrom_fmt_s = r'^recvfrom\((\d+),.*\) = \d+$'
    match = re.match(_recvfrom_fmt_s, line)
    if match is None:
        raise Exception(f"failed to parse recvfrom for {line}")

    socketfd = match.group(1)
    file_descriptors[int(socketfd)] = "recvfrom"


def __parse_read(line):
    _read_fmt_s = r'(read)\((\d+), ([\w"\\]+), (\d+)\).+'
    match = re.match(_read_fmt_s, line)
    if match is None:
        raise Exception("failed to parse read")

    socketfd = match.group(2)
    src = file_descriptors[socketfd]
    read_bytes = match.group(3)
    # todo
    to_print = src + read_bytes[:10]
    if len(read_bytes >= 10):
        to_print = + " ..."
    print(to_print)
    return True


def __parse_write(line):
    _write_fmt_s = r'(write)\((\d+), ([\w"\\]+), (\d+)\).+'
    match = re.match(_write_fmt_s, line)
    if match is None:
        raise Exception(f"failed to parse write for {line}")
    # todo
    socketfd = match.group(2)
    write_bytes = match.group(3)
    src = file_descriptors[socketfd]

    to_print = src + write_bytes[:10]
    if len(write_bytes >= 10):
        to_print = + " ..."
    print(to_print)
    return True


def __mismatch(line):
    print(f"{C_FAIL}ERROR:{C_END} unrecognized {line}")
    return True


def _format_stream(line):
    if __test_prelude(line):
        return
    if line.startswith("recvfrom("):
        return __parse_recvfrom(line)
    if line.startswith("read("):
        return __parse_read(line)
    if line.startswith("write("):
        return __parse_write(line)

    return
    # exit(1)
    #
    # _fmt_fkts = [__test_prelude, __parse_read, __mismatch]
    # for f in _fmt_fkts:
    #     res = f(line)
    #     if res:
    #         break


strace_log = open("out/test_log.strace", "a")


def _receive_stream(stream, label):
    """Reads a stream line-by-line and reacts to output."""
    for line in iter(stream.readline, ''):
        # print(f"[{label}] {line.strip()}")
        print(f"{C_GREEN} Processing: {C_END} " + line[:20])
        strace_log.write(line)
        return
        # _format_stream(line)


async def _spawn_strace_process(pid):
    args = f"strace -p {pid} -e trace=read,write -xx -s 65535".split(" ")
    # args = f"strace -p {pid} -e trace=sendto,recvfrom,read,write -xx -s 65535".split(" ")
    # args = f"strace -p {pid} -e trace=all -xx -s 65535".split(" ")
    # args = f"strace -p {pid} -e trace=all -xx -s 65535".split(" ")
    # args = f"strace -p {pid} -e trace=sendto,recvfrom,send,recv,read,write,close,open,socket,bind,listen,accept,connect -xx -s 65535".split(" ")
    try:
        print(f"{C_GREEN} [+] Starting strace for {pid} {C_END}")
        process = subprocess.Popen(
            args,
            stderr=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True
        )

        stderr_thread = threading.Thread(target=_receive_stream, args=(process.stderr, "STDERR"))
        stdout_thread = threading.Thread(target=_receive_stream, args=(process.stdout, "STDOUT"))
        stderr_thread.start()
        stdout_thread.start()

        while process.poll() is None:
            await asyncio.sleep(5)

        stderr_thread.join()
        stdout_thread.join()

    finally:
        process.stderr.close()  # Ensure we close the stream
        process.stdout.close()
        process.wait()  # Wait for process to finish
        print(f"[+] Exited strace for for {pid} with exitcode {process.returncode}")
        strace_log.close()


async def do_strace(process: psutil.Process):
    await _spawn_strace_process(process.pid)
