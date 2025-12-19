import asyncio

import frida
from loguru import logger
import re
import select
import subprocess
import threading
from argparse import Namespace
from datetime import datetime
from typing import Tuple, List, Dict

import psutil

from utils.trace_builder import TraceBuilder
from utils.helpers import PROGRAM_TITLE_NAME


active_sockets: Dict[int, str] = dict()
unfinished_storage = dict()


class CancellationContext:
    def __init__(self):
        self._event = threading.Event()

    def set(self):
        self._event.set()

    def is_canceled(self):
        return self._event.is_set()


def __test_prelude(line):
    # prelude example: 'strace: Process 2221620 attached with 7 threads'
    # in such a case we just skip parsing
    match = re.match(r'strace: Process \d+ attached', line)
    if match is None:
        return False
    return True

def __get_pid(line):
    match = re.match(r"^\[pid\s+(\d+)\](.*)$", line)
    if match is None:
        raise Exception(f"error while parsing pid for line {line}")
    pid = int(match.group(1))
    return pid

def __test_unfinished(line):
    # There may be system call has started but has not yet completed.
    # This typically happens when strace is tracing a system call that is currently blocked or waiting for data.
    # Example: 'read(34,  <unfinished ...>'
    return "<unfinished ...>" in line

def __test_resumed(line):
    return re.fullmatch(r"(.*)<\.\.\.\s+\w+\s+resumed>(.*)", line) is not None

def __get_function_name_and_rest_from_unfinished(line):
    match = re.match(r"^\[pid\s*\d+\]\s*\d+:\d+:\d+.?\d*\s*(\w+)(.*)<unfinished\s*\.\.\.>$", line)
    if match is None:
        raise Exception(f"no match found, unexpected {line}")
    function_name = match.group(1)
    rest = match.group(2)
    return function_name, rest

def __get_function_name_and_rest_from_resumed(line):
    match = re.match(r"^\[pid\s*\d+\]\s*\d+:\d+:\d+.?\d*\s*<\.\.\.\s*(\w+)\s*resumed>(.*)$", line)
    if match is None:
        raise Exception(f"no match found, unexpected {line}")
    function_name = match.group(1)
    rest = match.group(2)
    return function_name, rest

def __store_unfinished(line):
    pid = __get_pid(line)
    if unfinished_storage.get(pid) is None:
        unfinished_storage[pid] = dict()
    function_name, rest = __get_function_name_and_rest_from_unfinished(line)
    unfinished_storage[pid][function_name] = rest
    logger.trace(f"store unfinished {line}")
    # print(f"WARN: store unfinished line {line}")
    return None

def __resume_unfinished(line):
    pid = __get_pid(line)
    function_name, rest = __get_function_name_and_rest_from_resumed(line)
    try:
        start = unfinished_storage[pid][function_name]
        del unfinished_storage[pid][function_name]
        if len(unfinished_storage[pid]) == 0:
            del unfinished_storage[pid]

        timestamp = datetime.now().strftime("%H:%M:%S")
        res = f"[pid {pid}] {timestamp} {function_name}{start}{rest}"
        logger.trace(f"resumed unfinished {res}")
        # print(f"WARN: resumed unfinished {res}")
    except KeyError:
        return None
    return _get_formatted_line_as_dict(res, False)

def __parse_close(line):
    # Match: close(14) = 0
    match = re.match(r'^close\((\d+)\)\s*=\s*\d+$', line)
    if match:
        fd = int(match.group(1))
        # Remove from global dict to stop recording junk data on reused FDs
        if fd in active_sockets:
            del active_sockets[fd]
            logger.trace(f"Closed tracked FD {fd}")
    return None

def __parse_sendto(line):
    _sendto_fmt_s = r'^sendto\((\d+),.*\)\s*=\s*\d+$'
    match = re.match(_sendto_fmt_s, line)
    if match is None:
        raise Exception(f"failed to parse sendto for {line}")

    file_descriptor_socket = int(match.group(1))
    active_sockets[file_descriptor_socket] = "sendto"

def __parse_accept4(line):
    _accept4_fmt_s = r'^accept4\(\d+,.*\)\s*=\s*(\d+)$'
    match = re.match(_accept4_fmt_s, line)
    if match is None:
        if __test_error_match(line):
            return None
        raise Exception(f"failed to parse accept4: {line}")

    file_descriptor_socket = int(match.group(1))
    active_sockets[file_descriptor_socket] = "accept4"
    logger.debug(f"Found relevant file descriptor number for network communication: {file_descriptor_socket}", )
    return dict(functionName="accept4", src_fd=str(file_descriptor_socket))


def __parse_recvfrom(line):
    _recvfrom_fmt_s = r'^recvfrom\((\d+),.*\)\s*=\s*\d+$'
    match = re.match(_recvfrom_fmt_s, line)
    if match is None:
        if __test_error_match(line):
            return None
        raise Exception(f"failed to parse recvfrom: {line}")

    file_descriptor_socket = int(match.group(1))
    active_sockets[file_descriptor_socket] = "recvfrom"
    logger.debug(f"Found relevant file descriptor number for network communication: {file_descriptor_socket}", )
    return dict(functionName="recvfrom", src_fd=str(file_descriptor_socket))

def __test_error_match(line):
    # there may be syscalls which fail and should be repeated, these can be ignored
    # error_match = re.match(r"^\w+\(\d+,\s*0x[0-9A-Fa-f]+,\s*\d+\)\s*=\s*-1\s*EAGAIN.*$", line)
    error_match = re.match(r"(^.*\s=\s-1\sEAGAIN.*$)", line)
    return error_match is not None

def __parse_read(line):
    _read_fmt_s = r'(read)\((\d+),\s*\"([0-9A-Fa-f]*)\",\s*(\d+)\).+'
    match = re.match(_read_fmt_s, line)
    if match is None:
        if __test_error_match(line):
            return None
        raise Exception(f"failed to parse read: {line}")

    file_descriptor_socket = int(match.group(2))
    src = active_sockets.get(file_descriptor_socket)
    if src is None:
        # if there is no src, this IO write is not relevant for us
        return None
    read_bytes = match.group(3)
    return dict(functionName="read", src_fd=src, data="0x" + read_bytes)

def __parse_write(line):
    _write_fmt_s = r'(write)\((\d+),\s?\"([0-9A-Fa-f]*)\"[\s,\d)=]+'
    # _write_fmt_s = r'(write)\((\d+<[a-fA-F0-9]+>), ([\w"\\]+), (\d+)\).+'
    match = re.match(_write_fmt_s, line)
    if match is None:
        if __test_error_match(line):
            return None
        raise Exception(f"failed to parse write: {line}")
    file_descriptor_socket = int(match.group(2))
    write_bytes = match.group(3)
    src = active_sockets.get(file_descriptor_socket)
    if src is None:
        # if there is no src, this IO write is not relevant for us
        return None
    return dict(functionName="write", src_fd=src, data="0x" + write_bytes)

def __parse_writev(line):
    _writev_fmt_s = r'^(writev)\((\d+),\s?\[\{iov_base=\"([0-9A-Fa-f]*)\",\siov_len=\d+\}\],\s+\d+\s?\)\s?=\s?\d+$'
    match = re.match(_writev_fmt_s, line)
    if match is None:
        if __test_error_match(line):
            return None
        raise Exception(f"failed to parse writev: {line}")
    file_descriptor_socket = int(match.group(2))
    write_bytes = match.group(3)
    src = active_sockets.get(file_descriptor_socket)
    if src is None:
        # if there is no src, this IO write is not relevant for us
        return None
    return dict(functionName="writev", src_fd=src, data="0x" + write_bytes)

# def __mismatch(line):
#     logger.error("unrecognized line: ", line)
#     # print(f"{C_FAIL}ERROR:{C_END} unrecognized {line}")
#     return True

def __remove_pid_and_time_prefix(line):
    # we still added the time within strace command to prevent partial syscall logs
    strip_pid_regex = r"^(\[pid\s+\d+\]\s[\d:\s]+)(.*)$"
    match = re.match(strip_pid_regex, line)
    try:
        return match.group(2)
    except AttributeError:
        raise Exception(f"Unable to parse line {line}")

def __get_function_name_of_interest_with_fd_num(line) -> Tuple[str | None, int | None]:
    # returns None if the function is not of interest
    # else, it returns the function name
    match = re.match(r"^.*(read|write|writev|recvfrom|accept4)\s?[(](\d+).*$", line)
    if match is None:
        return None, None
    fn_name = match.group(1)
    fd = int(match.group(2))
    return fn_name, fd

def __test_is_relevant(line) -> bool:
    if "resumed" in line:
        return True
    if "close(" in line: return True

    fn_name, fd = __get_function_name_of_interest_with_fd_num(line)
    if fn_name is None:
        return False
    if fn_name == "recvfrom" or fn_name == "accept4":
        return True
    return not active_sockets.get(fd) is None

def _get_formatted_line_as_dict(line, do_relevance_rests=True) -> dict | None:
    if do_relevance_rests:
        if not __test_is_relevant(line):
            return None

        if __test_unfinished(line):
            return __store_unfinished(line)
        if __test_resumed(line):
            resumed_line = __resume_unfinished(line)
            if resumed_line is not None:
                logger.trace(f"resumed line {resumed_line}")
                # print("[DEBUG] resumed line: ", resumed_line)
            return resumed_line

        if __test_prelude(line):
            return None

    short_line = __remove_pid_and_time_prefix(line)
    if short_line.startswith("recvfrom("):
        return __parse_recvfrom(short_line)
    if short_line.startswith("accept4("):
        return __parse_accept4(short_line)
    if short_line.startswith("read("):
        return __parse_read(short_line)
    if short_line.startswith("close("):
        return __parse_close(short_line)
    if short_line.startswith("write("):
        return __parse_write(short_line)
    if short_line.startswith("writev("):
        return __parse_writev(short_line)

    raise NotImplementedError(f"Unexpected branch, unknown line start {short_line}")

def _receive_stream(stream, label, cancel_context: CancellationContext, builder: TraceBuilder):
    """Reads a stream line-by-line and reacts to output."""
    # with open("/tmp/debug_log", "w") as file:
    while not cancel_context.is_canceled():
        try:
            rlist, _, _ = select.select([stream], [], [], 1)  # Check if there is data to read
            if len(rlist) == 0:
                continue
            if stream.closed:
                cancel_context.set()
                continue
            line = stream.readline()
            if not line:  # End of stream
                break
            cleaned_line = line.replace("\\x", "").strip()
            # file.write(f"strace: {cleaned_line}\n")
            # logger.trace("strace received line: " + str(cleaned_line))
            data = _get_formatted_line_as_dict(cleaned_line)
            # logger.debug("DATA: " + str(data))
            if data is None:
                # logger.trace(f"strace skipped line {line[:50].strip() + "..."}")
                pass
            if data is not None:
                # to_print = json.dumps(data) + "\n"
                builder.write_trace(data)

                # print(f"[+] {type(to_print)} {to_print}")
        except ValueError as e:
            # in on closed
            if cancel_context.is_canceled():
                break
            logger.error(f"Unexpected branch during strace receive stream: {e} ")

async def _spawn_strace_process(process_name: psutil.Process, pid: str, builder: TraceBuilder,
                                cancel_context: CancellationContext):
    # -s: print all data and do not abbreviate the data
    # -f: also follow subprocesses
    # -t: we need to add time in order to prevent logging of partial syscalls
    # -xx hex format

    args = f"strace -p {pid} -s 65535 -f -t -e signal=none -e trace=close,writev,accept4,read,write,recvfrom,sendto,send -xx".split(
        " ")
    # args = f"strace -p {pid} -s 65535 -f -t -e signal=none -e trace=all -xx".split(
    #     " ")
    process = None
    try:
        process = subprocess.Popen(
            args,
            stderr=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
            universal_newlines=True
        )

        # create threads
        stderr_thread = threading.Thread(target=_receive_stream,
                                         args=(process.stderr, "STDERR", cancel_context, builder))
        stdout_thread = threading.Thread(target=_receive_stream,
                                         args=(process.stdout, "STDOUT", cancel_context, builder))

        # start threads
        stderr_thread.start()
        stdout_thread.start()

        logger.debug(f"strace attached to PID {pid} ({process_name})")

        # wait for threads
        await asyncio.gather(
            asyncio.to_thread(stderr_thread.join),
            asyncio.to_thread(stdout_thread.join)
        )

    finally:
        if process is not None:
            logger.debug("Waiting for process to finish...")
            process.wait()  # Wait for process to finish
            logger.debug(f"Closing stderr and stdout for {process_name}")
            process.stderr.close()  # Ensure we close the stream
            process.stdout.close()


            logger.debug(f"Exited strace for {pid} with exitcode {process.returncode}")

        # if not strace_debug_log.closed:
        #     strace_debug_log.flush()
        #     strace_debug_log.close()


async def attach_strace(args: Namespace, processes: List[Tuple[frida.core.Device, psutil.Process, frida.core.Session]], trace_builder: TraceBuilder,
                        cancel_context: CancellationContext):
    if args.skip_strace_logging:
        return

    loop = asyncio.get_running_loop()
    tasks = []
    for device, process, session in processes:
        process_name = args.exec if args.exec else process.name()

        tasks.append(
            loop.create_task(_spawn_strace_process(process_name, str(process.pid), trace_builder, cancel_context),
                             name=f"strace_pid_{process.pid}"))

    logger.info(PROGRAM_TITLE_NAME + " strace started.")