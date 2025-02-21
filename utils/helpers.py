import sys


def keep_script_running():
    try:
        sys.stdin.read()  # Keeps the script running
    except KeyboardInterrupt:
        print("Exiting...")


def exit_error(reason):
    print(f"\033[031mERROR:\033[0m {reason}")
    sys.exit(1)
