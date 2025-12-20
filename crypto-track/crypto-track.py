#!/usr/bin/env python

import asyncio
import os.path
import re
from typing import List, Tuple

import frida.core
import psutil
from loguru import logger

import utils.argparser as argparse
import utils.helpers as helpers
import utils.logging_config  # noqa: F401
import utils.process as process_utils
from instrumentation.eva_strace import CancellationContext, attach_strace
from utils.trace_builder import TraceBuilder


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


async def _attach_frida(processes):
    for device, process, session in processes:
        script = session.create_script(__get_instrumentation_file())
        script.on("message", _on_message)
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
                # just a assertion that the retrieved module name matches the one provided in the arguments
                raise e
            logger.critical(
                f"The module << {module} >> could not be found in the target process."
            )
            exit(1)
        # if args.exec:
        #     stdout, stderr = process.communicate()
        #     logger.debug(f"stdout: {stdout}")
        #     logger.debug(f"stderr: {stderr}")

    logger.info(helpers.PROGRAM_TITLE_NAME + " frida instrumentation ready.")


async def run():
    processes = process_utils.get_frida_session(args)

    processes: List[Tuple[frida.core.Device, psutil.Process, frida.core.Session]]
    session: frida.core.Session
    device: frida.core.Device

    cancel_context = CancellationContext()

    try:
        await asyncio.create_task(
            attach_strace(args, processes, trace_builder, cancel_context)
        )
        await asyncio.create_task(_attach_frida(processes))
        #
        # if args.exec:
        #     stdout, stderr = processes[0][1].communicate()
        #     logger.debug(f"stdout: {stdout}")
        #     logger.debug(f"stderr: {stderr}")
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
        # print(f"{C_GREEN}[+] Stopping event aggregator...{C_END}")


if __name__ == "__main__":
    helpers.set_title()
    helpers.check_and_abort_if_running()
    args = argparse.do_parse_args()
    trace_builder: TraceBuilder = TraceBuilder(args)
    logger.debug("Created trace builder.")
    if not args.skip_strace_logging:
        helpers.check_for_root()
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        logger.info(f"Received CTRL-C, exiting CryptoTrack.")
