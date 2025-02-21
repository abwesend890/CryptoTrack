# Root Priviledges
Either one needs to start the frida server with root privileges or the event aggregator itself.

# Further Notes on System Changes
The frida docs states that one should change

kernel.yama.ptrace_scope to 0

The current value can be seen with sysctl kernel.yama.ptrace_scope
In my case the default is 1.

This can be done by:
sudo sysctl kernel.yama.ptrace_scope=0


Afterwards, one may change this setting back to 1
sudo sysctl kernel.yama.ptrace_scope=1
