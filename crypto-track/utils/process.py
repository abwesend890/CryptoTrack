import subprocess
import sys
from typing import List, Union
from loguru import logger

import time
import psutil
import frida
import pty
import os
import utils.helpers as helpers


def get_pid_by_name(process_name):
    """
    Returns the PID(s) of a process given its name.

    :param process_name: Name of the process
    :return: List of PIDs matching the process name (if multiple processes are running)
    """
    matching_pids = []
    for process in psutil.process_iter(["pid", "name"]):
        try:
            if process.info["name"] == process_name:
                matching_pids.append(process.info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return matching_pids


# def retrieve_process_id(process_name_or_id) -> List[int]:
#     if type(process_name_or_id) == str:
#         pids = get_pid_by_name(process_name_or_id)
#         if len(pids) < 1:
#             helpers.exit_error(
#                 f"Process name \033[033m{process_name_or_id}\033[0m not found."
#             )
#         return pids
#
#     if type(process_name_or_id) == int:
#         pid = process_name_or_id
#
#     return [pid]

def retrieve_process_id(process_name_or_id: Union[str, int]) -> List[int]:
    # PID by int
    if isinstance(process_name_or_id, int):
        return [process_name_or_id]

    # Process Name (with retry)
    if isinstance(process_name_or_id, str):
        return _wait_for_process_by_name(process_name_or_id)

    raise AssertionError("process_name_or_id must be either a string or an integer")


def _wait_for_process_by_name(process_name: str) -> List[int]:
    # Try immediately (fast path)
    pids = get_pid_by_name(process_name)
    if pids:
        return pids

    # If not found, enter the backoff loop
    # The generator provides the exact seconds to sleep for each step
    for sleep_seconds in helpers.exponential_backoff_timer(timeout=60):
        logger.error(f"Process {process_name} not found, waiting for {sleep_seconds} seconds.")
        time.sleep(sleep_seconds)

        pids = get_pid_by_name(process_name)
        if pids:
            return pids

    # Final failure after timeout
    logger.critical(f"Process {process_name} not found. Exiting.")
    sys.exit(1)


def _attach_process(device, pid):
    try:
        session = device.attach(pid)
        process = psutil.Process(pid)
        # print(
        #     f"[+] Attached to process \033[33m{process.name()}\033[0m with PID \033[33m{pid}\033[0m"
        # )
        return device, process, session
    except frida.ProcessNotFoundError as e:
        helpers.exit_error(e)


def _get_frida_session_by_name_or_pid(device, args):
    process_identifier = args.process_name if args.pid is None else args.pid
    pid_list = retrieve_process_id(process_identifier)
    logger.info(f"Target library name: '{args.lib}'")
    logger.info(f"Target process name: '{args.process_name}'")
    logger.info(f"Target process IDs ({len(pid_list)}): {", ".join([str(pid) for pid in pid_list])}")
    return [_attach_process(device, pid) for pid in pid_list]


def _get_frida_session_by_spawning_process(device, args):
    # this function does not yet work as expected

    #     cmd_list = args.exec.split(" ")
    #     pid = device.spawn(cmd_list)
    #     session = frida.attach(pid)
    #     return [(device, psutil.Process(pid), session)]

    # pid = device.spawn(args.exec.split(" "))
    # session = device.attach(pid)
    # process = psutil.Process(pid)
    # print(
    #     f"Attached to process \033[33m{process.name()}\033[0m with PID \033[33m{pid}\033[0m"
    # )
    # return session

    # Use `subprocess` to spawn the process and redirect stdout/stderr
    # master_fd, slave_fd = pty.openpty()  # Create a pseudo-terminal pair

    # # Spawn the process with Frida
    pid = device.spawn(args.exec.split(" "))
    #
    # process = subprocess.Popen(
    #     args.exec.split(" "),
    #     stdin=subprocess.PIPE,
    #     stdout=subprocess.PIPE,
    #     stderr=subprocess.PIPE,
    #     text=True,
    # )
    #
    # pid = process.pid
    #
    session = device.attach(pid)

    # os.kill(pid, signal.SIGSTOP)
    # os.kill(pid, signal.SIGCONT)
    # if args.stdin is not None:
    #     process.stdin.write(args.stdin)

    logger.debug(f"Spawned process {args.exec} with PID: {pid}")

    # Attach to the spawned process with Frida
    # session = device.attach(pid)

    psutil_process = psutil.Process(pid)

    # print(
    #     f"Attached to process \033[33m{psutil_process.name()}\033[0m with PID \033[33m{pid}\033[0m"
    # )

    # stdout, stderr = process.communicate()
    # print("Process stdout:")
    # print(stdout)
    # print("Process stderr:")
    # print(stderr)

    return [(device, psutil_process, session)]


def get_frida_session(args):
    # return _get_frida_session_by_name_or_pid(frida.get_local_device(), args)

    uid = os.geteuid()

    # get frida device
    if uid == 0 and args.use_frida_remote_device:
        device = frida.get_remote_device()
    elif uid == 0 and not args.use_frida_remote_device:
        device = frida.get_local_device()
    else:
        print("Warning: Not running as root. Assure frida server is running as root.")
        device = frida.get_remote_device()

    # get frida session with process
    if args.exec is None:
        return _get_frida_session_by_name_or_pid(device, args)

    if args.exec is not None:
        return _get_frida_session_by_spawning_process(device, args)



    raise AssertionError("Unexpected branch in get_frida_session")
