#!/usr/bin/env python

import asyncio
import utils.logging_config  # noqa: F401
from loguru import logger
from typing import List

import frida.core
import psutil

import utils.argparser as argparse
import utils.helpers as helpers
import utils.process as process_utils
from instrumentation.eva_strace import CancellationContext, attach_strace
from utils.helpers import C_GREEN, C_END, C_ORANGE
from utils.trace_builder import TraceBuilder


# Define a message handler to process log messages
def _on_message(message, data):
    if message["type"] == "send":
        logger.trace(f"received message of type {type(message["payload"])}")
        if type(message["payload"]) is dict:
            trace_builder.write_trace(message["payload"])
            return
        if type(message["payload"]) is list:
            custom_message_type = message["payload"][0]
            if custom_message_type == "LOG":
                loglevel = message["payload"][1]
                payload = message["payload"][2]
                logger.log(loglevel, payload)
            return
        raise NotImplementedError("Unexpected message type")
    elif message["type"] == "error":
        logger.error(message["stack"])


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
        #
        # print(
        #     f"{C_GREEN}[+] Frida attached to {C_ORANGE}{number_hooked}{C_GREEN} function calls ({C_ORANGE}{module_name_hooked}{C_GREEN}) on {C_ORANGE}{process.name()} ({process.pid}) {C_GREEN}... {C_END}")
        logger.info(
            f"Frida attached to {number_hooked} function calls ({module_name_hooked}) on {process.name()} ({process.pid}) ...")
        if args.exec:
            stdout, stderr = process.communicate()
            print(f"stdout: {stdout}")
            print(f"stderr: {stderr}")


async def run():
    processes = process_utils.get_frida_session(args)

    processes: List[psutil.Process]
    session: frida.core.Session
    device: frida.core.Device

    cancel_context = CancellationContext()

    try:
        await asyncio.create_task(_attach_frida(processes))
        await asyncio.create_task(attach_strace(args, processes, trace_builder, cancel_context))

        if args.process_name is not None or args.pid:
            await helpers.keep_script_running(processes)
    except asyncio.CancelledError:
        cancel_context.set()
        logger.info(f"Stopping event aggregator.")
        # print(f"{C_GREEN}[+] Stopping event aggregator...{C_END}")


if __name__ == "__main__":
    helpers.set_title()
    helpers.check_and_abort_if_running()
    args = argparse.do_parse_args()
    trace_builder: TraceBuilder = TraceBuilder(args)
    if not args.skip_strace_logging:
        helpers.check_for_root()
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        logger.info(f"Received CTRL-C, exiting event aggregator.")
        # print("[!] Received CTRL-C, exiting event aggregator.")
