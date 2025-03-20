# Root Priviledges

- Either one needs to start the frida server with root privileges or the event aggregator itself.
- For strace to work correctly, root priviledges are also required.

# Requirements

## Pipenv

Shell can be activated by using `pipenv shell`

### sudo with pipenv

If we use sudo to execute python, the python path changes.
This can by circumvented by using `sudo env PATH=$PATH`.
That way the correct python interpreter is used when then pipenv shell is activated.

## Webpack

In order to be able to use multiple .js source files, we bundle all files together with webpack.
That's also why we have a node_modules, package.json, and webpack.config.js
Make sure to execute make in order to create the main instrumentation file if not yet present (instrumentation/js/bundled_instrumentation.js)

# Further Notes on System Changes

The frida docs states that one should change

kernel.yama.ptrace_scope to 0

The current value can be seen with sysctl kernel.yama.ptrace_scope
In my case the default is 1.

This can be done by:
sudo sysctl kernel.yama.ptrace_scope=0

Afterwards, one may change this setting back to 1
sudo sysctl kernel.yama.ptrace_scope=1

# Configuring Log Level

The log level can be configured using the environment variable LOG_LEVEL. By default, it is set to "INFO". The following
log levels are available:

- TRACE
- DEBUG
- INFO (default)
- WARNING

[//]: # (- between info and warning)

[//]: # (- SUCCESS)


[//]: # (after warning)

[//]: # (- ERROR)

[//]: # (- CRITICAL)
