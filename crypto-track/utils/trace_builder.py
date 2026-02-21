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
        self._buffer = []
        self._flush_delay_ns = 0.5 * 10**9  # multiply to get nanoseconds
        # as we delay writing to the output file to reorder trace elements if necessary,
        # we need to periodically ensure that the buffer is written to the file even if no event is triggered
        self._stop_event = threading.Event()
        self._flush_thread = threading.Thread(target=self._flush_worker, daemon=True)
        self._flush_thread.start()
        logger.debug("Trace builder initialized.")

    @cached_property
    def _trace_file_object(self) -> typing.TextIO:
        return self._get_trace_file_object()

    def __del__(self):
        self.close()
        self._trace_file_object.close()

    def _get_filename(self):
        if self._args.outfile is not None:
            return self._args.outfile

        process_reference = (
            self._args.pid if self._args.pid is not None else self._args.process_name
        )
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

    @staticmethod
    def _fix_hex_padding(value):
        """
        Pads odd-length hex strings with a leading zero.
        Example: '0x1' -> '0x01', '0xabc' -> '0x0abc'
        Returns non-hex or non-string values untouched.
        """
        if (
            isinstance(value, str)
            and value.startswith(("0x", "0X"))
            and (len(value) & 1)
        ):
            return value[:2] + "0" + value[2:]

        return value

    def _get_constant_argument(self, payload, arg_name):
        value = payload.get(arg_name)
        if arg_name == "retval":
            value = TraceBuilder._fix_hex_padding(value)
        result = dict(name=arg_name, type="constant", value=value)
        return result

    def _get_timestamp(self, payload):
        timestamp = payload.get("timestamp", None)
        if timestamp is None:
            logger.trace(
                f"No timestamp found in payload {payload}. Using fallback timestamp."
            )
        timestamp = int(timestamp) if timestamp is not None else time.time_ns()
        return timestamp

    def _build_trace(self, payload):
        timestamp = self._get_timestamp(payload)

        # format function arguments
        skip_keys = ["retval", "functionName", "timestamp"]
        if not self._args.append_backtrace:
            skip_keys.append("backtrace")

        function_args = [
            self._get_constant_argument(payload, arg_name)
            for arg_name in payload.keys()
            if arg_name not in skip_keys
        ]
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

    def close(self):
        """
        Stops the background thread and flushes everything remaining.
        """
        # Signal the background thread to stop
        self._stop_event.set()
        # Wait for the thread to finish (with a short timeout to prevent hanging)
        if self._flush_thread.is_alive():
            self._flush_thread.join(timeout=1.0)
        # Final flush of EVERYTHING (ignoring timestamps)
        with self._lock:
            for trace_line in self._buffer:
                self._trace_file_object.write(json.dumps(trace_line) + "\n")
            self._trace_file_object.flush()
            self._buffer = []

    def _flush_buffer(self):
        """
        Shared logic to flush items older than cutoff_time.
        Must be called while holding self._lock.
        """
        if not self._buffer:
            return

        cutoff_time = time.time_ns() - self._flush_delay_ns
        split_index = 0

        # Identify how many items are old enough to be written
        for trace_line in self._buffer:
            if trace_line["time"] > cutoff_time:
                break
            split_index += 1

        if split_index > 0:
            trace_lines_to_write = self._buffer[:split_index]
            self._buffer = self._buffer[split_index:]

            for trace_line in trace_lines_to_write:
                self._trace_file_object.write(json.dumps(trace_line) + "\n")

            self._trace_file_object.flush()

    def _flush_worker(self):
        """
        Background thread that periodically checks the buffer.
        """
        while not self._stop_event.is_set():
            with self._lock:
                self._flush_buffer()

            sleep_seconds = (self._flush_delay_ns / 1_000_000_000) / 4
            self._stop_event.wait(sleep_seconds)

    def _sort_buffer(self):
        self._buffer.sort(key=lambda x: x["time"])

    def write_trace(self, payload):
        trace_line = self._build_trace(payload)
        with self._lock:
            self._buffer.append(trace_line)
            self._sort_buffer()
