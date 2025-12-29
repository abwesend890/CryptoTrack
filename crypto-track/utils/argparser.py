import argparse
import os
import sys


def validate_args(parser, args):
    """
    Ensures either `--name` or `--pid` is provided, but not both.
    """
    if args.exec and (args.pid or args.process_name):
        print("Error: execute can not be used together with process name or pid.")
        exit_error(*locals().values())

    if args.process_name and args.pid:
        print("Error: You can provide either a process name or a PID, but not both.")
        exit_error(*locals().values())

    if not args.process_name and not args.pid and not args.exec:
        print("Error: You must provide either a process name, a PID, or a executable.")
        exit_error(*locals().values())

    if args.stdin and not args.exec:
        print("Error: --stdin can only be used with exec")
        exit_error(*locals().values())


def exit_error(parser, args):
    parser.print_help()
    sys.exit(1)


def do_parse_args():
    parser = argparse.ArgumentParser(
        description="A script to analyze processes and their library usage.",
        epilog="Note: Either --process-name or --pid must be specified, but not both.",
        fromfile_prefix_chars="@",
    )

    # Process name argument
    parser.add_argument(
        "--process-name",
        "-n",
        type=str,
        help="The name of the process to attach (e.g., 'python', 'chrome').",
    )

    # PID argument
    parser.add_argument(
        "--pid", "-p", type=int, help="The PID of the process to attach (e.g., 1234)."
    )

    # Process execute argument
    parser.add_argument(
        "--exec",
        "-e",
        type=str,
        help="The path of the executable to spawn with frida (e.g., '/bin/python').",
    )

    # Process stdin for execute argument
    parser.add_argument(
        "--stdin",
        type=str,
        help="The input to be passed a spawned process.",
    )

    parser.add_argument(
        "--outfile",
        type=str,
        help="Filename to write to in the ./out/ directory.",
    )

    parser.add_argument(
        "--lib",
        "-l",
        type=str,
        default="libcrypto.so.3",
        help="The name of the library to check. This must not be the path but only the library name. "
        "Else, the current implementation runs into problems with internal call filtering. "
        "Note that the instrumentation requires some of libcrypto.so.3 native functions.",
    )

    parser.add_argument(
        "--print-function-names",
        action="store_true",
        help="Print the names of the functions being hooked.",
    )

    parser.add_argument(
        "--append-backtrace",
        action="store_true",
        help="append backtrace information to the trace output.",
    )

    parser.add_argument(
        "--log-internal-events",
        action="store_true",
        help="do not skip, but log events which are triggered from within the provided library file",
    )

    # parser.add_argument(
    #     "--add-argument-description",
    #     action="store_true",
    #     help="This additional value may confuse the SPECMON parser, thus it needs to be manually enabled"
    # )

    parser.add_argument(
        "--skip-strace-logging",
        action="store_true",
        help="do not log write, sendto, read and recvfrom which are retrieved via strace",
    )

    parser.add_argument(
        "--use-frida-remote-device",
        action="store_true",
        help="use the frida remote device even if the program is executed as root",
    )

    parser.add_argument(
        "--full-function-trace",
        action="store_true",
        help="Print the full trace of all called functions.",
    )
    parser.add_argument(
        "--skip-function",
        nargs="+",
        help='do not instrument functions which are prefixed with given strings. For example, --full-function-trace is used, you may want to skip instrumentation of functions prefixed with "BN_".',
        default=[],
    )

    # Parse arguments
    args = parser.parse_args()

    # Validate mutually exclusive options
    validate_args(parser, args)

    return args
