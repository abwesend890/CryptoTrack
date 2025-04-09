import frida
import setproctitle
import asyncio
import os
import sys
from typing import List, Tuple

import psutil

PROGRAM_TITLE_NAME = "Awesome Event Aggregator"

C_GREEN = '\033[92m'
C_ORANGE = '\033[33m'
C_WARNING = '\033[93m'
C_FAIL = '\033[91m'
C_END = '\033[0m'


async def keep_script_running(processes: List[Tuple[frida.core.Device, psutil.Process, frida.core.Session]]):
    for device, process, session in processes:
        try:
            while process.is_running():
                await asyncio.sleep(2)
            # sys.stdin.read()  # Keeps the script running
        except KeyboardInterrupt:
            print("Exiting...")


def exit_error(reason):
    print(C_FAIL + f"ERROR: {C_END} {reason}")
    sys.exit(1)


def check_for_root():
    if os.geteuid() != 0:
        print(C_FAIL + "[-] This script must be executed as root." + C_END, file=sys.stderr)
        exit(1)
    return True


def check_and_abort_if_running():
    """
    Retrieves the current script name, infers the process name,
    checks if the process is already running, and aborts if so (Linux version).
    """
    script_name = os.path.basename(sys.argv[0])
    process_name = os.path.splitext(script_name)[0]
    current_pid = os.getpid()

    process_list = list(
        filter(lambda x: x.name() == PROGRAM_TITLE_NAME and x.pid != current_pid, psutil.process_iter()))
    if len(process_list) > 0:
        print(
            f"{C_FAIL}[-] Process '{PROGRAM_TITLE_NAME}' is already running (PID: {current_pid}). Aborting.{C_END}",
            file=sys.stderr)
        sys.exit(1)


def set_title():
    setproctitle.setproctitle(PROGRAM_TITLE_NAME)
