import threading

import psutil
import subprocess


def _read_stream(stream, label):
    """Reads a stream line-by-line and reacts to output."""
    for line in iter(stream.readline, ''):
        print(f"[{label}] {line.strip()}")


async def _spawn_strace_process(pid):
    args = f"strace -p {pid} -e trace=sendto,recvfrom,read,write -xx -s 65535".split(" ")
    # args = ["ping", "-c", "4", "google.com"],
    try:
        process = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True  # Ensures output is returned as text, not bytes
        )
        print(f"logging strace for {pid}")

        # Run readers in separate threads
        stdout_thread = threading.Thread(target=_read_stream, args=(process.stdout, "STDOUT"))
        stderr_thread = threading.Thread(target=_read_stream, args=(process.stderr, "STDERR"))

        stdout_thread.start()
        stderr_thread.start()

        process.wait()  # Wait for process to finish
        stdout_thread.join()
        stderr_thread.join()
        #
        # # Read output line by line as it arrives
        # for line in iter(process.stdout.readline, ''):
        #     print(f"Got output: {line.strip()}")  # React to each line
    finally:
        print(f"finished logging strace for {pid}, {process.returncode}")
        process.stdout.close()  # Ensure we close the stream
        process.wait()  # Wait for process to finish


async def do_strace(process: psutil.Process):
    await _spawn_strace_process(process.pid)
