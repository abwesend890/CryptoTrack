import time
import os
import sys
import getpass
import subprocess

import psutil


def keep_script_running(process: psutil.Process):
    try:
        while process.is_running():
            time.sleep(2)
        # sys.stdin.read()  # Keeps the script running
    except KeyboardInterrupt:
        print("Exiting...")


def exit_error(reason):
    print(f"\033[031mERROR:\033[0m {reason}")
    sys.exit(1)


def check_and_elevate():
    """
    Checks if the script has root access. If not, prompts the user for sudo password.
    """
    if os.geteuid() == 0:
        print("[+] Running as root.")
        return True

    print("[-] Root privileges required.")
    choice = input("Would you like to enter your sudo password to continue? (y/n): ")
    if choice.lower() == 'y':
        sudo_password = getpass.getpass("Enter your sudo password: ")
        command = ["sudo", "-S", sys.executable] + sys.argv
        print(f"re-executing command: {' '.join(command)}")
        try:
            process = subprocess.Popen(command, stdin=subprocess.PIPE, text=True)
            process.stdin.write(sudo_password + "\n")
            process.stdin.flush()
        except Exception as e:
            print(f"[!] Elevation failed: {e}")
        finally:
            process.communicate()
            process.stdin.close()
            exit(process.wait())
    else:
        print("[!] Exiting. Please run the script with sudo.")
        sys.exit(1)
