#!/usr/bin/env python

import utils.process as process_utils
import utils.helpers as helpers
import utils.argparser as argparse
import frida


def main(args):
    processes = process_utils.get_frida_session(args)
    for device, process, session in processes:

        # Define a message handler to process log messages
        def on_message(message, data):
            if message["type"] == "send":
                print(f"[LOG] {message['payload']}")
            elif message["type"] == "error":
                print(f"[ERROR] {message['stack']}")

        with open("instrumentation/openssl_libcrypto.js", "r") as file:
            script = session.create_script(file.read())
            script.load()
            script.on("message", on_message)
        #
        # with open("instrumentation/openssl.js", "r") as file:
        #     script_send_recv = session.create_script(file.read())
        #     script_send_recv.load()
        #     script_send_recv.on("message", on_message)

        # Maybe this was used once, but as the variables do not seem to be used currently... commenting out
        # try:
        #     # pprint.pprint(script.exports_sync.enumerate_modules())
        #     ssllib = script.exports_sync.getssllib(args.lib)
        # except frida.core.RPCException as e:
        #     helpers.exit_error(str(e).split("\n")[0])
        #
        # sslfuncs = script.exports_sync.getmodulefunctions(args.lib)

        script.exports_sync.hooksslfunctions(args.lib, args.print_function_names, args.print_function_trace)

        if args.print_function_names:
            input("Press any key to continue...")

        if args.stdin is not None:
            process.stdin.write(args.stdin)

        print("> Listening for function calls...")

        if args.exec:
            stdout, stderr = process.communicate()
            print(f"stdout: {stdout}")
            print(f"stderr: {stderr}")
        # if args.exec is not None:
        #     device.resume(pid)
        #     print(f"Process {process} resumed.")

    if args.process_name is not None or args.pid or process.poll() is not None:
        helpers.keep_script_running()
    print("> Finished. Exiting event aggregator.")


if __name__ == "__main__":
    args = argparse.do_parse_args()
    main(args)

# print("Retrieved sslib3.so")
# print(dir(ssllib))
# for i in ssllib.items():
#     print(i)


# print("Device:")
# print(dir(device))


# print("Session:")
# print(dir(session))


# all_modules = [m["name"] for m in script.exports.enumerate_modules()]

# a = list(filter(lambda x: "ssl" in x, all_modules))
# print(a)


# script = session.create_script(
#     """
# rpc.exports.enumerateModules = () => {
#   return Process.enumerateModules();
# };

# rpc.exports.getssllib = () => {
#     return Process.getModuleByName("libssl3.so")
# };
# """
# )
# script.on("message", on_message)
# script.load()

# # JavaScript code to enumerate loaded libraries
# script_code = """
#     rpc.exports.enumeratelibraries = function () {
#         return Module.enumerateModules();
#     };
# """
# # Load the script into the target process
# script = session.create_script(script_code)
# script.load()


# script = session.create_script(
#     """
#     console.log("Hello from Frida!");
# """
# )
# script.load()

# # Call the exported function to get the libraries
# libraries = script.exports_sync.enumeratelibraries()

# # Print the libraries
# print("Loaded Libraries:")
# for lib in libraries:
#     print(f"Name: {lib['name']}, Base Address: {hex(lib['base'])}, Size: {lib['size']}")


# process = device.get_process(thunderbird_pid)
# print(dir(process))

# for process in device.enumerate_processes():
#     session = device.attach(process.pid)
#     break


# pids = [2817748]  # Replace with actual PIDs
# for pid in pids:
#     try:
#         session = device.attach(pid)
#         print(f"Attached to PID {pid}")
#         session.detach()
#     except frida.ProcessNotFoundError:
#         print(f"Failed to attach to PID {pid}")


# target_module = session.get_module("libssl3.so")

# # Enumerate symbols in the module
# for symbol in target_module.enumerate_symbols():
#     print(f"Name: {symbol.name}, Address: {symbol.address}")
