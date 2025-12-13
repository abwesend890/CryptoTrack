# Low Level Execution
For a simpler execution, have a look at the `README.md` in the parent directory.
If you want to execute CryptoTrack without `docker`, continue reading here.

# CryptoTrack Requirements
Make sure to have `pipenv` and `npm` installed.

## root privileges
CryptoTrack requires root privileges for frida and strace to work correctly.

## pipenv

The python virtual environment can be installed with `make install`.
Afterward, the virtual environment on the shell can be activated by using `pipenv shell`.

### sudo with pipenv
If we use `sudo` to execute python, the python path changes. Thus, we also loose the virtual environment.
This can by circumvented by using `sudo env PATH=$PATH`.
That way the correct python interpreter is kept when then `pipenv shell` was used.

#### Alternative: python-sudo.sh
You can also make use of the `python-sudo.sh` script and execute crypto-track as follows: `./python-sudo.sh crypto-track.py ...`.
This also allows to execute CryptoTrack in Pycharm. Ensure to read the comments within `python-sudo.sh` if you want to use this.

## node modules
Once `make install` is executed, next to the python environment, `npm` will install `webpack` to the development dependencies.

### webpack

In order to be able to use multiple `.js` source files, we bundle all files together with `webpack`.
That's also why we have a `node_modules`, `package.json`, and `webpack.config.js`
Make sure to execute `make build` in order to create the main instrumentation file if not yet present `(instrumentation/js/bundled_instrumentation.js)`

## ptrace scope
This tool makes use of **frida**. The frida docs states that one should change

`kernel.yama.ptrace_scope` to `0`

The current value can be seen with `sysctl kernel.yama.ptrace_scope`

In my case the default is `1`.

This can be done by:
`sudo sysctl kernel.yama.ptrace_scope=0`

Afterwards, one may change this setting back to 1
`sudo sysctl kernel.yama.ptrace_scope=1`

# Log Level configuration

The log level can be configured using the environment variable `LOG_LEVEL`. By default, it is set to `INFO`. The following
log levels are available:

- `TRACE`
- `DEBUG`
- `INFO` (default)
- `WARNING`

[//]: # (- between info and warning)

[//]: # (- SUCCESS)


[//]: # (after warning)

[//]: # (- ERROR)

[//]: # (- CRITICAL)

# Example CMD:
- `./python-sudo.sh crypto-track.py -n nginx --outfile /tmp/trace.log`
- `make && sudo env PATH=$PATH python ./crypto-track.py -n nginx -l libcrypto.so.3 --outfile /tmp/trace.log`

