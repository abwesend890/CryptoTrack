import json
from functools import cached_property

from .helpers import PROGRAM_TITLE_NAME
import os
import stat
import threading
import time
import typing
from loguru import logger
from argparse import Namespace
from datetime import datetime


class TraceBuilder:
    def __init__(self, args):
        self._args: Namespace = args
        self._lock = threading.Lock()

    @cached_property
    def _trace_file_object(self) -> typing.TextIO:
        return self._get_trace_file_object()

    def __del__(self):
        self._trace_file_object.close()

    def _get_filename(self):
        if self._args.outfile is not None:
            return self._args.outfile

        process_reference = self._args.pid if self._args.pid is not None else self._args.process_name
        timestamp = datetime.now().strftime("%Y%m%d%H%M%S")

        return f"out/{PROGRAM_TITLE_NAME}_{timestamp}_{process_reference}_trace.log"

    def _get_trace_file_object(self) -> typing.TextIO:
        log_file = self._get_filename()
        logger.info(f"Result Trace at: '{log_file}'")
        if not os.path.exists(os.path.dirname(log_file)):
            os.makedirs(os.path.dirname(log_file), exist_ok=True)

        try:
            # Check if the file exists and what type it is
            file_stat = os.stat(log_file)

            if stat.S_ISFIFO(file_stat.st_mode):
                # make the pipe writable without waiting for a reader
                # the pipe is still blocking if not cleared
                # still, this allows crypto-track to start tracing despite the pipe was not yet connected
                fd = os.open(log_file, os.O_RDWR)
                return os.fdopen(fd, "w", buffering=1)

        except FileNotFoundError:
            pass
        except OSError:
            pass

            # FALLBACK: Open as a regular log file
        return open(log_file, "w", buffering=1)

    def _get_constant_argument(self, payload, arg_name):
        value = payload.get(arg_name)
        result = dict(name=arg_name, type="constant", value=value)
        return result

    def _get_timestamp(self, payload):
        timestamp = payload.get("timestamp", None)
        if timestamp is None:
            logger.trace(f"No timestamp found in payload {payload}. Using fallback timestamp.")
        timestamp = int(timestamp) if timestamp is not None else time.time_ns()
        return timestamp

    def _build_trace(self, payload):
        timestamp = self._get_timestamp(payload)

        # format function arguments
        skip_keys = ["retval", "functionName", "timestamp"]
        if not self._args.append_backtrace:
            skip_keys.append("backtrace")

        function_args = [self._get_constant_argument(payload, arg_name) for arg_name in
                         payload.keys() if arg_name not in skip_keys]
        function_args = list(filter(lambda x: x is not None, function_args))

        # format function return value
        retval_value = self._get_constant_argument(payload, "retval")
        retval = dict(name="pair", type="function")
        if retval_value.get("value") is not None:
            retval["args"] = [retval_value]

        # format event
        event = dict(name=payload["functionName"], type="function", args=function_args)

        # format function pair
        function_pair = dict(name="pair", type="function", args=[event, retval])

        # format trace
        trace = dict(time=timestamp, event=function_pair)
        return trace

    def write_trace(self, payload):
        trace = self._build_trace(payload)
        with self._lock:
            self._trace_file_object.write(json.dumps(trace) + "\n")
            self._trace_file_object.flush()
