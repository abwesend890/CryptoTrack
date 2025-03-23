import json
import os
import threading
import typing
from argparse import Namespace
from loguru import logger
import time
from datetime import datetime


class TraceBuilder:
    def __init__(self, args):
        self._args: Namespace = args
        self._file_descriptor: typing.TextIO = self._get_trace_file_descriptor()
        self._lock = threading.Lock()

    def __del__(self):
        self._file_descriptor.close()

    def _get_filename(self):
        if self._args.outfile is not None:
            return self._args.outfile

        process_reference = self._args.pid if self._args.pid is not None else self._args.process_name
        timestamp = datetime.now().strftime("%Y%m%d%H%M%S")

        return f"{timestamp}_{process_reference}_ea_trace"

    def _get_trace_file_descriptor(self) -> typing.TextIO:
        if not os.path.exists("out"):
            os.mkdir("out")

        log_file = f"out/{self._get_filename()}.log"
        logger.info(f"logging event trace to {os.getcwd()}/{log_file}")
        return open(log_file, "w")

    def _get_constant_argument(self, payload, arg_name):
        value = payload.get(arg_name)
        # if value is None:
        #     return None
        result = dict(name=arg_name, type="constant", value=value)
        return result

    def _build_trace(self, payload):
        # format function arguments
        skip_keys = ["retval", "functionName", ]
        if not self._args.append_backtrace:
            skip_keys.append("backtrace")

        function_args = [self._get_constant_argument(payload, arg_name) for arg_name in
                         payload.keys() if arg_name not in skip_keys]
        function_args = list(filter(lambda x: x is not None, function_args))

        # format function return value
        retval_value = self._get_constant_argument(payload, "retval")
        retval = dict(name="pair", type="function")
        if retval_value.get("retval") is not None:
            retval["args"] = [retval_value]

        # format event
        event = dict(name=payload["functionName"], type="function", args=function_args)

        # format function pair
        function_pair = dict(name="pair", type="function", args=[event, retval])

        # format trace
        trace = dict(time=time.time_ns(), event=function_pair)
        return trace

    def write_trace(self, payload):
        trace = self._build_trace(payload)
        with self._lock:
            self._file_descriptor.write(json.dumps(trace) + "\n")
            self._file_descriptor.flush()
