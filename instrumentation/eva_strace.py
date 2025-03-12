import asyncio
import re
import select
import threading

import psutil
import subprocess

from utils.helpers import C_GREEN, C_END, C_FAIL, C_WARNING, C_ORANGE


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


def _receive_stream(stream, label, cancel_context):
    """Reads a stream line-by-line and reacts to output."""
    while not cancel_context.is_canceled():
        try:
            rlist, _, _ = select.select([stream], [], [], 1)  # Check if there is data to read
            if len(rlist) == 0:
                continue
            line = stream.readline()
            if not line:  # End of stream
                break
            cleaned_line = line.replace("\\x", "").strip()
            # print(f"{label} Processing: " + cleaned_line)
            strace_log.write(cleaned_line + "\n")
        except ValueError:
            # in on closed
            if cancel_context.is_canceled():
                break
            print(f"{C_FAIL}[-] Unexpected branch{C_END}")


class CancellationContext:
    def __init__(self):
        self._event = threading.Event()

    def set(self):
        self._event.set()

    def is_canceled(self):
        return self._event.is_set()


async def _spawn_strace_process(process_name, pid, cancel_context):
    # args = f"strace -p {pid} -e trace=read,write,network,sendto,recvfrom -xx -s 65535".split(" ")
    # args = f"strace -p {pid} -e trace=desc,network,sendto,recvfrom -xx -s 65535".split(" ")
    # args = f"strace -p {pid} -e trace=read,write -xx -s 65535".split(" ")
    # args = f"strace -p {pid} -e trace=sendto,recvfrom,read,write -xx -s 65535".split(" ")
    # args = f"strace -p {pid} -e trace=all -xx -s 65535".split(" ")
    # args = f"strace -p {pid} -e trace=all -xx -s 65535".split(" ")
    # args = f"strace -p {pid} -e trace=sendto,recvfrom,send,recv,read,write,close,open,socket,bind,listen,accept,connect -xx -s 65535".split(
    # args = f"strace -p {pid} -e trace=sendto,recvfrom,send,sendto,sendmsg,recv,read,write,close,desc,open,socket,bind,listen,accept,connect -xx -s 200".split(" ")
    # args = f"strace -p {pid} -xx -s 200".split(" ")
    args = f"strace -p {pid} -s 3000 -f -e trace=read,write,recvfrom -xx".split(
        " ")
    try:
        print(f"{C_GREEN}[+] strace attached to {C_ORANGE}{pid} ({process_name}) {C_END}")
        process = subprocess.Popen(
            args,
            stderr=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,  # Line-buffered
            universal_newlines=True
        )

        # create threads
        stderr_thread = threading.Thread(target=_receive_stream, args=(process.stderr, "STDERR1", cancel_context))
        stdout_thread = threading.Thread(target=_receive_stream, args=(process.stdout, "STDOUT", cancel_context))

        # start threads
        stderr_thread.start()
        stdout_thread.start()

        # wait for threads

        await asyncio.gather(
            asyncio.to_thread(stderr_thread.join),
            asyncio.to_thread(stdout_thread.join)
        )

    finally:
        # print(f"{C_GREEN}[+] Closing stderr stream for {C_ORANGE}{pid}{C_END}")
        process.stderr.close()  # Ensure we close the stream
        # print(f"{C_GREEN}[+] Closing stdout stream for {C_ORANGE}{pid}{C_END}")
        process.stdout.close()
        # print(f"{C_GREEN}[+] waiting for process {C_ORANGE}{pid}{C_END}")
        process.wait()  # Wait for process to finish
        print(
            f"{C_GREEN}[+] Exited strace for for {C_ORANGE}{pid}{C_GREEN} with exitcode {C_ORANGE}{process.returncode}{C_END}")
        strace_log.close()


async def do_strace(process: psutil.Process, cancel_context):
    await _spawn_strace_process(process.name(), process.pid, cancel_context)
