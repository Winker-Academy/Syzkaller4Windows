# Windows target

Windows target support is experimental. SyzKaller4Windows keeps the usual Syzkaller manager and fuzzer workflow while enabling a Linux host to build and run the Windows target in a VMware guest over SSH. Start with the repository [README](../../README.md) for setup.

The current setup does not provide Windows kernel code coverage. Program execution, syscall descriptions, and crash transport are available, but a lost guest connection should be confirmed with guest crash data or a debugger before it is treated as a driver bug.

The Windows syscall descriptions are in `sys/windows/`. Add a description for each driver interface, then regenerate the descriptions and rebuild the host and guest programs together after changing them.
