#!/usr/bin/env python
import asyncio
import json
import os
import time

import frida.core
import psutil

import utils.helpers
import utils.process as process_utils
import utils.helpers as helpers
import utils.argparser as argparse
from instrumentation.eva_strace import do_strace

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


async def run():
    processes = process_utils.get_frida_session(args)

    # Define a message handler to process log messages
    def on_message(message, data):
        if message["type"] == "send":
            trace = _build_trace(message["payload"])
            trace_log_fd.write(json.dumps(trace) + "\n")
        elif message["type"] == "error":
            print(f"[ERROR] {message['stack']}")

    process: psutil.Process
    session: frida.core.Session
    device: frida.core.Device

    loop = asyncio.get_running_loop()
    tasks = []

    for device, process, session in processes:
        with open("instrumentation/openssl_libcrypto.js", "r") as file:
            script = session.create_script(file.read())
            script.load()
            script.on("message", on_message)

        if not args.skip_strace_logging:
            tasks.append(loop.create_task(do_strace(process), name=f"strace_pid_{process.pid}"))

        # if not args.skip_strace_logging:
        #     asyncio.gather(*[do_strace(process)])
        #
        # with open("instrumentation/openssl.js", "r") as file:
        #     script_send_recv = session.create_script(file.read())
        #     script_send_recv.load()
        #     script_send_recv.on("message", on_message)

        # Maybe this was used once, but as the variables do not seem to be used currently... commenting out
        # try:
        #     # pprint.pprint(script.exports_sync.enumerate_modules())
        #     ssllib = script.exports_sync.getssllib(args.lib)
        # except frida.core.RPCException as e:
        #     helpers.exit_error(str(e).split("\n")[0])
        #
        # sslfuncs = script.exports_sync.getmodulefunctions(args.lib)

        script.exports_sync.setprogramoptions(args.__dict__)
        script.exports_sync.hooksslfunctions()

        if args.print_function_names:
            input("Press any key to continue...")

        if args.stdin is not None:
            process.stdin.write(args.stdin)

        print("> Listening for function calls...")

        if args.exec:
            stdout, stderr = process.communicate()
            print(f"stdout: {stdout}")
            print(f"stderr: {stderr}")
        # if args.exec is not None:
        #     device.resume(pid)
        #     print(f"Process {process} resumed.")

    print(tasks)
    await asyncio.gather(*tasks)

    if args.process_name is not None or args.pid or process.poll() is not None:
        await helpers.keep_script_running(process)
    print("[+] Finished. Exiting event aggregator.")


if __name__ == "__main__":
    args = argparse.do_parse_args()
    if not args.skip_strace_logging:
        helpers.check_for_root()
    trace_log_fd = get_trace_file_descriptor(args)
    asyncio.run(run())
    trace_log_fd.close()
