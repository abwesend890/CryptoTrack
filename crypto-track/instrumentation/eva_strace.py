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


class StraceParsingError(Exception):
    pass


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
    match = re.match(r"strace: Process \d+ attached", line)
    return match is not None


def __get_pid(line):
    match = re.match(r"^\[pid\s+(\d+)\](.*)$", line)
    if match is None:
        raise StraceParsingError(f"error while parsing pid for line {line}")
    return int(match.group(1))


def __test_unfinished(line):
    # There may be system call has started but has not yet completed.
    # This typically happens when strace is tracing a system call that is currently blocked or waiting for data.
    # Example: 'read(34,  <unfinished ...>'
    return "<unfinished ...>" in line


def __test_resumed(line):
    return re.fullmatch(r"(.*)<\.\.\.\s+\w+\s+resumed>(.*)", line) is not None


def __get_function_name_and_rest_from_unfinished(line):
    match = re.match(
        r"^\[pid\s*\d+\]\s*\d+:\d+:\d+.?\d*\s*(\w+)(.*)<unfinished\s*\.\.\.>$", line
    )
    if match is None:
        raise StraceParsingError(f"no match found, unexpected {line}")
    # function_name, rest
    return match.group(1), match.group(2)


def __get_function_name_and_rest_from_resumed(line):
    match = re.match(
        r"^\[pid\s*\d+\]\s*\d+:\d+:\d+.?\d*\s*<\.\.\.\s*(\w+)\s*resumed>(.*)$", line
    )
    if match is None:
        raise StraceParsingError(f"no match found, unexpected {line}")
    # function_name, rest
    return match.group(1), match.group(2)


def __store_unfinished(line):
    pid = __get_pid(line)
    if pid is None:
        raise StraceParsingError("unexpected store unfinished: line witout PID")

    if unfinished_storage.get(pid) is None:
        unfinished_storage[pid] = dict()
    function_name, rest = __get_function_name_and_rest_from_unfinished(line)
    unfinished_storage[pid][function_name] = rest
    logger.trace(f"store unfinished {line}")
    return None


def __resume_unfinished(line):
    pid = __get_pid(line)
    if pid is None:
        raise StraceParsingError("unexpected resume unfinished: line witout PID")

    function_name, rest = __get_function_name_and_rest_from_resumed(line)
    try:
        start = unfinished_storage[pid][function_name]
        del unfinished_storage[pid][function_name]
        if len(unfinished_storage[pid]) == 0:
            del unfinished_storage[pid]

        timestamp = datetime.now().strftime("%H:%M:%S")
        res = f"[pid {pid}] {timestamp} {function_name}{start}{rest}"
        logger.trace(f"resumed unfinished {res}")
    except KeyError:
        return None
    return _get_formatted_line_as_dict(res, False)


def __parse_sendto(line):
    match = re.match(r"^sendto\((\d+),\s*\"([0-9A-Fa-f]*)\",\s*\d+.*\)\s*=\s*\d+", line)
    if match is None:
        if __test_error_match(line):
            return None
        raise StraceParsingError(f"failed to parse sendto for {line}")
        # return None

    fd = match.group(1)

    is_whitelisted = fd in active_sockets
    is_explicit_inet = "AF_INET" in line

    if is_whitelisted or is_explicit_inet:
        if is_explicit_inet:
            active_sockets[fd] = "sendto"

        data = match.group(2)
        return dict(functionName="sendto", src_fd="sendto", data="0x" + data)

    return None


def __parse_accept4(line):
    if "AF_INET" not in line:
        return None

    match = re.match(
        r"^accept4\(\d+[<>:\[\]\w\.]+,.*\)\s*=\s*(\d+[\[\]<>:\w\.\-]+)", line
    )
    if match is None:
        if __test_error_match(line):
            return None
        raise StraceParsingError(f"failed to parse accept4: {line}")

    fd = match.group(1)
    active_sockets[fd] = "accept4"
    logger.debug(f"Whitelisted INET socket via accept4: {fd}")
    return dict(functionName="accept4", src_fd=str(fd))


def __parse_recvfrom(line):
    match = re.match(r"^recvfrom\((\d+[\[\]<>:\w]+),.*\)\s*=\s*\d+", line)
    if match is None:
        if __test_error_match(line):
            return None
        raise StraceParsingError(f"failed to parse recvfrom: {line}")

    fd = match.group(1)

    if fd in active_sockets:
        return dict(functionName="recvfrom", src_fd=str(fd))

    if "AF_INET" in line:
        active_sockets[fd] = "recvfrom"
        logger.debug(f"Whitelisted INET socket via recvfrom: {fd}")
        return dict(functionName="recvfrom", src_fd=str(fd))

    return None


def __test_error_match(line):
    # there may be syscalls which fail and should be repeated, these can be ignored
    # error_match = re.match(r"^\w+\(\d+,\s*0x[0-9A-Fa-f]+,\s*\d+\)\s*=\s*-1\s*EAGAIN.*$", line)
    return re.match(r"(^.*\s=\s-1\sEAGAIN.*$)", line) is not None


def __parse_read(line):
    match = re.match(
        r"(read)\((\d+[\[\]<>:\w]+),\s*\"([0-9A-Fa-f]*)\",\s*(\d+)\)", line
    )
    if match is None:
        if __test_error_match(line):
            return None
        raise StraceParsingError(f"failed to parse read: {line}")

    fd = match.group(2)
    src = active_sockets.get(fd)

    # If no src exists, this I/O write is irrelevant.
    if src is None:
        return None

    read_bytes = match.group(3)

    # Do not write trace line if there is no data to trace
    if len(read_bytes) == 0:
        return None
    return dict(functionName="read", src_fd=src, data="0x" + read_bytes)


def __parse_write(line):
    match = re.match(r"(write)\((\d+[\[\]<>:\w]+),\s?\"([0-9A-Fa-f]*)\"", line)
    if match is None:
        if __test_error_match(line):
            return None
        raise StraceParsingError(f"failed to parse write: {line}")

    fd = match.group(2)
    src = active_sockets.get(fd)

    # If no src exists, this I/O write is irrelevant.
    if src is None:
        return None

    write_bytes = match.group(3)
    return dict(functionName="write", src_fd=src, data="0x" + write_bytes)


def __parse_writev(line):
    match = re.match(
        r"^(writev)\((\d+[\[\]<>:\w]+),\s?\[\{iov_base=\"([0-9A-Fa-f]*)\",\siov_len=\d+\}\],\s+\d+",
        line,
    )
    if match is None:
        if __test_error_match(line):
            return None
        raise StraceParsingError(f"failed to parse writev: {line}")

    fd = match.group(2)
    src = active_sockets.get(fd)

    # If no src exists, this I/O write is irrelevant.
    if src is None:
        return None

    write_bytes = match.group(3)
    return dict(functionName="writev", src_fd=src, data="0x" + write_bytes)


def __remove_pid_and_time_prefix(line):
    strip_pid_regex = r"^(\[pid\s+\d+\]\s[\d:\s.]+)(.*)$"
    match = re.match(strip_pid_regex, line)
    try:
        return match.group(2)
    except AttributeError:
        # Fallback: return line as-is
        return line


def __get_function_name_of_interest_with_fd_num(line) -> Tuple[str | None, int | None]:
    # returns None if the function is not of interest
    # else, it returns the function name

    match = re.match(
        r"^.*(read|write|writev|recvfrom|accept4)\s?[(](\d+[\[\]<>:\w]+).*$", line
    )

    # future work might need connect, send, sendto; my test environment did not make use of these syscalls
    # match = re.match(r"^.*(read|write|writev|recvfrom|accept4|connect|send|sendto)\s?[(](\d+[\[\]<>:\w]+).*$", line)

    if match is None:
        return None, None
    fn_name = match.group(1)
    fd = match.group(2)
    return fn_name, fd


def __test_is_relevant(line) -> bool:
    if "resumed" in line:
        return True
    if "close(" in line:
        return True

    fn_name, fd = __get_function_name_of_interest_with_fd_num(line)
    if fn_name is None:
        return False

    # Discovery functions
    if fn_name in ["recvfrom", "accept4", "connect"]:
        return True

    # Sendto validation
    if fn_name == "sendto" or fn_name == "send":
        if "AF_INET" in line:
            return True
        return active_sockets.get(fd) is not None

    return not active_sockets.get(fd) is None


def __parse_close(line):
    match = re.match(r"^close\((\d+[\[\]<>:\w]+)\)\s*=\s*\d+", line)
    if match:
        fd = match.group(1)
        if fd in active_sockets:
            del active_sockets[fd]
            logger.trace(f"Closed tracked FD {fd}")
            return dict(functionName="close", src_fd=str(fd))
    return None


def _get_formatted_line_as_dict(line, do_relevance_rests=True) -> dict | None:
    if __test_prelude(line):
        return None

    if do_relevance_rests:
        if not __test_is_relevant(line):
            return None
        if __test_unfinished(line):
            return __store_unfinished(line)
        if __test_resumed(line):
            return __resume_unfinished(line)

    short_line = __remove_pid_and_time_prefix(line)

    # if short_line.startswith("connect("):  return __parse_connect(short_line)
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
    if short_line.startswith("sendto("):
        return __parse_sendto(short_line)
    # if short_line.startswith("send("):     return __parse_sendto(short_line)

    return None


def _receive_stream(
    stream, label, cancel_context: CancellationContext, builder: TraceBuilder
):
    while not cancel_context.is_canceled():
        try:
            # Check if there is data to read
            rlist, _, _ = select.select([stream], [], [], 1)
            if len(rlist) == 0:
                continue
            if stream.closed:
                cancel_context.set()
                continue
            line = stream.readline()
            if not line:
                break  # End of stream

            cleaned_line = line.replace("\\x", "").strip()
            data = _get_formatted_line_as_dict(cleaned_line)

            if data is not None:
                builder.write_trace(data)

        except ValueError as e:
            if cancel_context.is_canceled():
                break
            logger.error(f"Unexpected branch during strace receive stream: {e} ")


async def _spawn_strace_process(
    process_name: psutil.Process,
    pid: str,
    builder: TraceBuilder,
    cancel_context: CancellationContext,
):
    # -s: print all data and do not abbreviate the data
    # -f: also follow subprocesses
    # -t: may be changed to nanosecond timestamp for usage in trace builder at some point
    # -xx hex format
    # -yy decode fds / print all available information associated with file
    #                    / this is important to prevent some garbage data reads/writes
    # TRACE COMMAND: Includes connect, close, send, etc.
    args = f"strace -p {pid} -yy -s 536870912 -f -t -e signal=none -e trace=close,writev,accept4,read,write -xx".split(
        " "
    )

    process = None
    try:
        process = subprocess.Popen(
            args,
            stderr=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
            universal_newlines=True,
        )

        # create threads
        stderr_thread = threading.Thread(
            target=_receive_stream,
            args=(process.stderr, "STDERR", cancel_context, builder),
        )
        stdout_thread = threading.Thread(
            target=_receive_stream,
            args=(process.stdout, "STDOUT", cancel_context, builder),
        )

        # start threads
        stderr_thread.start()
        stdout_thread.start()

        logger.debug(f"strace attached to PID {pid} ({process_name})")

        # wait for threads
        await asyncio.gather(
            asyncio.to_thread(stderr_thread.join), asyncio.to_thread(stdout_thread.join)
        )
    finally:
        if process is not None:
            logger.debug("Waiting for process to finish...")
            process.wait()
            process.stderr.close()
            process.stdout.close()

            logger.debug(f"Exited strace for {pid} with exitcode {process.returncode}")


async def attach_strace(
    args: Namespace,
    processes: List[Tuple[frida.core.Device, psutil.Process, frida.core.Session]],
    trace_builder: TraceBuilder,
    cancel_context: CancellationContext,
):
    if args.skip_strace_logging:
        return

    loop = asyncio.get_running_loop()
    tasks = []
    for device, process, session in processes:
        process_name = args.exec if args.exec else process.name()

        tasks.append(
            loop.create_task(
                _spawn_strace_process(
                    process_name, str(process.pid), trace_builder, cancel_context
                ),
                name=f"strace_pid_{process.pid}",
            )
        )

    logger.info(PROGRAM_TITLE_NAME + " strace started.")


# =========================
# maybe there is a use case for this for other applications
# =========================

#
# def __parse_connect(line):
#     if "AF_INET" not in line:
#         return None
#
#     # Handles: "connect(...) = -1 EINPROGRESS"
#     match = re.match(r'^connect\((\d+[\[\]<>:\w]+),.*\)\s*=\s*(-?\d+)', line)
#     if match is None:
#         if __test_error_match(line): return None
#         return None
#
#     fd = match.group(1)
#
#     # We whitelist the FD even if it returns -1 EINPROGRESS
#     active_sockets[fd] = "connect"
#     logger.debug(f"Whitelisted INET socket via connect: {fd}")
#     return None
#
