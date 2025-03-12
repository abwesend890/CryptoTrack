#!/usr/bin/env python

import asyncio
import json
import os
import time
from typing import List

import frida.core
import psutil

from utils.helpers import C_GREEN, C_FAIL, C_WARNING, C_END, C_ORANGE
import utils.process as process_utils
import utils.helpers as helpers
import utils.argparser as argparse
from instrumentation.eva_strace import do_strace, CancellationContext

from datetime import datetime


def get_trace_file_descriptor(cmd_args):
    # reference_name_in_log
    process_reference = cmd_args.pid if cmd_args.pid is not None else cmd_args.process_name
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    # create output directory
    if not os.path.exists("out"):
        os.mkdir("out")
    log_file_name = f"out/{timestamp}_{process_reference}_ea_trace.log"
    return open(log_file_name, "w")


def _get_constant_argument(payload, arg_name):
    value = payload.get(arg_name)
    if value is None:
        return None
    result = dict(type="constant", value=value)
    if args.add_argument_description:
        result["argument_description"] = arg_name
    return result


def _build_trace(payload):
    # format function arguments
    skip_keys = ["retval", "functionName", ]
    if not args.append_backtrace:
        skip_keys.append("backtrace")

    function_args = [_get_constant_argument(payload, arg_name) for arg_name in
                     payload.keys() if arg_name not in skip_keys]
    function_args = list(filter(lambda x: x is not None, function_args))

    # format function return value
    retval_value = _get_constant_argument(payload, "retval")
    retval = dict(name="pair", type="function")
    if retval_value is not None:
        retval["args"] = [retval_value]

    # format event
    event = dict(name=payload["functionName"], type="function", args=function_args)

    # format function pair
    function_pair = dict(name="pair", type="function", args=[event, retval])

    # format trace
    trace = dict(time=time.time_ns(), event=function_pair)
    return trace


# Define a message handler to process log messages
def _on_message(message, data):
    if message["type"] == "send":
        trace = _build_trace(message["payload"])
        trace_log_fd.write(json.dumps(trace) + "\n")
    elif message["type"] == "error":
        print(f"[ERROR] {message['stack']}")


async def _attach_frida(processes):
    for device, process, session in processes:
        with open("instrumentation/openssl_libcrypto.js", "r") as file:
            script = session.create_script(file.read())
            script.load()
            script.on("message", _on_message)

        script.exports_sync.setprogramoptions(args.__dict__)
        number_hooked, module_name_hooked = script.exports_sync.hook_ssl_functions()

        if args.print_function_names:
            input("Press any key to continue...")

        if args.stdin is not None:
            process.stdin.write(args.stdin)

        print(
            f"{C_GREEN}[+] Frida attached to {C_ORANGE}{number_hooked}{C_GREEN} function calls ({C_ORANGE}{module_name_hooked}{C_GREEN}) on {C_ORANGE}{process.name()} ({process.pid}) {C_GREEN}... {C_END}")

        if args.exec:
            stdout, stderr = process.communicate()
            print(f"stdout: {stdout}")
            print(f"stderr: {stderr}")


async def _attach_strace(processes, cancel_context):
    if args.skip_strace_logging:
        return

    loop = asyncio.get_running_loop()
    tasks = []
    for device, process, session in processes:
        tasks.append(loop.create_task(do_strace(process, cancel_context), name=f"strace_pid_{process.pid}"))


async def run():
    processes = process_utils.get_frida_session(args)

    processes: List[psutil.Process]
    session: frida.core.Session
    device: frida.core.Device

    cancel_context = CancellationContext()

    try:
        await asyncio.create_task(_attach_frida(processes))
        await asyncio.create_task(_attach_strace(processes, cancel_context))

        if args.process_name is not None or args.pid:
            await helpers.keep_script_running(processes)
    except asyncio.CancelledError:
        cancel_context.set()
        print(f"{C_GREEN}[+] Stopping event aggregator...{C_END}")


if __name__ == "__main__":
    helpers.set_title()
    helpers.check_and_abort_if_running()
    args = argparse.do_parse_args()
    if not args.skip_strace_logging:
        helpers.check_for_root()

    trace_log_fd = get_trace_file_descriptor(args)
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        print("[!] Received CTRL-C, exiting event aggregator.")

    trace_log_fd.close()
