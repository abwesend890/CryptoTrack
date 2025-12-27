#!/usr/bin/env python

import asyncio
import os.path
import re
from functools import lru_cache
from typing import List, Tuple, Dict

import frida.core
import psutil
from loguru import logger

# this needs to be loaded even if not detected by the IDE
# noinspect UnusedStatement
import utils.logging_config

import utils.argparser as argparse
import utils.helpers as helpers
import utils.process as process_utils
from instrumentation.eva_strace import CancellationContext, attach_strace
from utils.process import get_frida_device
from utils.trace_builder import TraceBuilder

global known_pids
known_pids: Dict[int, Tuple[frida.core.Device, psutil.Process, frida.core.Session]] = {}


def _on_message_logging(message):
    custom_message_type = message["payload"][0]
    if custom_message_type != "LOG":
        raise Exception("Unexpected branch 1")
    loglevel = message["payload"][1]
    payload = message["payload"][2]
    logger.log(loglevel, payload)


def _on_message_exception(message):
    custom_message_type = message["payload"][0]
    msg = message["payload"][1]
    if custom_message_type != "EXCEPTION":
        raise Exception("Unexpected branch 2")
    logger.error(f"Received exception message: {msg}")
    logger.error("Exiting...")
    exit(1)


# Entry point for messages received by the javascript api
def _on_message(message: dict | list, data) -> None:
    if message["type"] == "send":
        logger.trace(f"received message of type {type(message['payload'])}")
        if type(message["payload"]) is dict:
            trace_builder.write_trace(message["payload"])
            return None
        if type(message["payload"]) is list:
            if len(message["payload"]) == 0:
                raise Exception("Received an empty list payload")
            if message["payload"][0] == "LOG":
                return _on_message_logging(message)
            if message["payload"][0] == "EXCEPTION":
                return _on_message_exception(message)
            raise NotImplementedError(
                f"Received unexpected list payload {message['payload'][0]}"
            )
        raise NotImplementedError(f"Unexpected message type {type(message['payload'])}")
    elif message["type"] == "error":
        logger.error(message["stack"])


@lru_cache
def __get_instrumentation_file():
    path = "instrumentation/js/bundled_instrumentation.js"
    if not os.path.exists(path):
        logger.error(f"File {os.getcwd()}/{path} not found.")
        logger.error(
            "Make sure create the instrumentation file using webpack. Try using 'make' for a fast setup."
        )
        exit(1)

    with open(path, "r") as file:
        script_code = file.read()

    return script_code


async def _attach_frida_instrumentation_script(processes):
    for device, process, session in processes:
        script = session.create_script(__get_instrumentation_file())
        script.on("message", _on_message)

        # this errors on the first call with OS not supported, but not on the second...
        # unfortunately it does not seem to have effect
        # device.enable_spawn_gating()
        # device.on("spawn-added", on_spawn)
        # device.on("child-added", child_added)

        script.load()

        logger.debug("Waiting until program options can be passed to frida script...")
        await script.exports_async.can_set_program_options()
        script.exports_sync.set_program_options(args.__dict__)

        logger.debug("Waiting for instrumentation to be loaded...")
        await script.exports_async.script_loaded()
        available_methods = script.list_exports_sync()

        logger.trace(f"Available RPC Methods: {available_methods}")
        script.exports_sync.set_program_options(args.__dict__)

        try:
            number_hooked, module_name_hooked, functions = (
                await script.exports_async.hook_ssl_functions()
            )

            if args.print_function_names:
                input("Press any key to continue...")

            if args.stdin is not None:
                process.stdin.write(args.stdin)

            if args.exec is None:
                process_name = process.name()
            else:
                process_name = args.exec

            logger.debug(
                f"frida attached to {number_hooked} function calls ({module_name_hooked}) on '{process_name}' ({process.pid}) ..."
            )
        except frida.core.RPCException as e:
            res = re.match(r"Error: unable to find module '(.*)'\n.*", str(e))
            module = res.groups(1)[0]
            if res is None:
                # if we could not match then it is another error
                raise e
            if module != args.lib:
                # assert that the retrieved module name matches the name provided in the arguments
                raise e
            logger.critical(
                f"The module << {module} >> could not be found in the target process."
            )
            exit(1)

    logger.info(helpers.PROGRAM_TITLE_NAME + " frida instrumentation ready.")


async def run():
    processes = process_utils.get_frida_session(args)
    processes: List[Tuple[frida.core.Device, psutil.Process, frida.core.Session]]
    session: frida.core.Session
    device: frida.core.Device

    for dev, proc, sess in processes:
        known_pids[proc.pid] = (dev, proc, sess)

    cancel_context_strace = CancellationContext()
    # cancel_context_monitor = CancellationContext()

    try:
        await asyncio.create_task(
            attach_strace(args, processes, trace_builder, cancel_context_strace)
        )
        await asyncio.create_task(_attach_frida_instrumentation_script(processes))

        # await asyncio.create_task(monitor_processes(args, cancel_context_monitor))

        raise NotImplementedError(
            "This work has been started, but needs further development."
        )
        if args.exec:
            # time.sleep(1)
            device, process, session = processes[0]
            # session.resume()
            device.resume(process.pid)
            logger.debug(f"resumed pid {process.pid}")
            process.wait()

        if args.process_name is not None or args.pid:
            await helpers.keep_script_running(processes)
    except asyncio.CancelledError:
        cancel_context.set()
        logger.info(f"Stopping CryptoTrack.")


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
        logger.info(f"Received CTRL-C, exiting CryptoTrack.")


# ----------------------------------------
# RUNTIME PID MONITOR
# ----------------------------------------
# The apache server spawns new children. Child
# Gating is not supported by frida on linux for processes it attached to.
# This logic attempts to detect new PIDs with the proess name passed to crypto track.
# Unfortunately, even if a new PID is detected, frida fails to create a Session(?) for that process.
# def on_spawn(pid):
#     logger.info(f"New spawn: {pid}")
#     device = process_utils.get_frida_device(None)
#     logger.info(f"Device: {device}")
#     device, process, session = process_utils.attach_process(device, pid)
#     logger.info(f"Session: {session}")
#     _attach_frida_instrumentation_script([(device, process, session)])
#     session.resume(pid)
#
#
# def child_added(pid):
#     logger.info("CHHILD ADDED EVENT")
#     logger.info(pid)
#
# async def monitor_processes(args, cancel_context):
#     logger.info(f"Starting background monitor for: {args.process_name}")
#
#     while not cancel_context.is_canceled():
#         try:
#             logger.debug("Checking if there is a new PID")
#             current_pids = await asyncio.to_thread(
#                 process_utils.wait_for_process_by_name, args.process_name
#             )
#
#             for pid in current_pids:
#                 if pid not in known_pids:
#                     asyncio.create_task(on_spawn(pid))
#
#             for pid in list(known_pids.keys()):
#                 if not known_pids[pid][1].is_running():
#                     del known_pids[pid]
#
#         except Exception as e:
#             logger.error(f"Monitor error: {e}")
#
#         await asyncio.sleep(0.5)
