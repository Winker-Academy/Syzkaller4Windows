# SyzKaller4Windows

Run Syzkaller against Windows drivers from a Linux host. `syz-manager` controls VMware Workstation clones and stores the corpus and crash reports. Each Windows guest runs `syz-fuzzer` and `syz-executor`. The manager copies both binaries over SSH. Add a syzlang description for the driver you want to test.

The current Windows target does not collect kernel code coverage. It uses call results as fallback feedback and relies on Windows dumps or VMware bugcheck records to identify crashes.

## Requirements

- Linux x86-64 with Go 1.16 or newer, Make, Git, VMware Workstation, `vmrun`, `ssh`, and `scp`.
- A Windows x64 VM with VMware Tools, OpenSSH Server with key authentication, and the driver under test installed.
- A snapshot taken **while the base VM is powered off**. The example configuration names it `syzkaller-clean-flat`.
- An x64 Visual Studio Native Tools prompt to build the Windows executor.

If you want crash dumps, configure Windows to write small memory dumps to `%SystemRoot%\Minidump`, enable automatic restart, and keep a system-managed page file on the system drive. Include this setup in the base snapshot.

## Build

Build the manager and Windows Go programs on Linux:

```sh
git clone https://github.com/Winker-Academy/SyzKaller4Windows.git
cd SyzKaller4Windows
./build-linux-windows.sh
```

Copy this checkout, including the generated files and `bin/windows_amd64/build-revision.txt`, to the Windows build machine. Run `build-executor.bat` from an x64 Visual Studio Native Tools prompt, then copy `bin/windows_amd64/syz-executor.exe` back to the same location in the Linux checkout. Build the executor from the same revision and generated descriptions as the manager and fuzzer. The manager transfers the Windows binaries to each clone. You do not need to install them in the base VM.

## Configure and run

Copy [vmware.example.cfg](vmware.example.cfg) to a private file outside the checkout. Set `syzkaller` to the Linux checkout, `sshkey` and `ssh_user` to the guest credentials, and `vm.base_vmx` and `vm.snapshot` to the base VM and powered-off snapshot. Replace the `enable_syscalls` placeholders with the calls from your own driver description. The template will not run until those calls exist. Keep private keys and machine-specific settings out of Git.

The example sets `workdir` to `syzkaller-workdir`. Relative workdir paths are resolved from the directory where you start the manager. The empty `syzkaller-workdir` and `syzkaller-workdir-runs` directories are included in the repository. Git ignores their campaign contents.

`vm.count` is the total number of VM slots, including any slot reserved for reproduction. With `fuzzing_vms: 2` and `vm.count: 3`, two clones fuzz and the third starts when a reproduction is needed. The reproduction clone is not added automatically to `count`.

From the repository root, start the manager with your private configuration:

```sh
./bin/syz-manager -config /path/to/your.cfg
```

The status page uses the `http` address in the configuration. Stop the manager with `Ctrl+C` and wait for clone cleanup to finish. If the process is killed, the next startup attempts to remove stale clones. Set `vm.refresh_library: false` if you do not want the manager to refresh the VMware Workstation library after shutdown.

`vm.reuse_after_crash: true` resumes a rebooted clone after collecting its dump. Turn it off when each run needs a fresh disk state. `persistent_executor: true` runs several programs in one Windows executor process. It requires an executor built from this checkout.

## Read the results

The manager writes its results under `workdir`. `attempted total` counts programs sent for execution, including programs that did not finish before a crash. `corpus` counts programs retained for mutation. `cover 0` reflects the lack of Windows kernel coverage. `signal` is fallback feedback based on call results, not a count of covered instructions.

`[Crash Detected!]` reports a lost VM connection. The event appears in `crashes` while `crash checks pending` shows that Windows evidence is still being collected. Check the crash directory to distinguish a confirmed bugcheck from a connection loss.

Each directory under `crashes` groups reports with the same crash description. `logN` contains programs observed around an event. They are candidates, not proven causes. When available, `dumpN.dmp` is the Windows dump and `analysisN.txt` contains bugcheck evidence and debugger output. If reproduction matches the bugcheck on a clean clone, the manager saves `repro.prog`. For IOCTL crashes, it screens logged `CreateFile`/`DeviceIoControl` pairs on one clone and retests the candidate alone on a fresh clone. The saved program is confirmed but may still be unminimized.

With `vm.analyze_crash_dump: true`, KD runs during the campaign and can delay clone restart. To analyze saved dumps later on Windows, run `tools/analyze-crashes.ps1` against a copy of the `crashes` directory.

To archive a finished campaign and start with an empty workdir, wait for the manager to exit, then run:

```sh
./tools/rotate-workdir.py /path/to/your.cfg
```

The script moves `syzkaller-workdir` into a dated folder under `syzkaller-workdir-runs` and recreates the empty workdir. It refuses to run while the manager or clone directories are still present.

## Describe a driver

Add a syzlang file under `sys/windows/` that models the device open and the requests you want to fuzz. Give the open call a resource type that the request consumes. Fix any control code that selects a specific operation and describe its input buffers and lengths. A `bytesize[buffer]` field starts with the buffer's size, though later mutations can change the declared length independently. Add the call names to `enable_syscalls`, then rebuild the descriptions, Windows Go binaries, and executor.

## License and credits

Apache 2.0. See [LICENSE](LICENSE), [AUTHORS](AUTHORS), and [CONTRIBUTORS](CONTRIBUTORS). This repository builds on [Syzkaller](https://github.com/google/syzkaller) and [BeneficialCode/syzkaller-win](https://github.com/BeneficialCode/syzkaller-win). Winker Academy maintains this independent project.
