# silobox

Containers without a virtual machine. On Windows, of Linux and Windows images, with no Hyper-V, no WSL and no
background service. On Linux, without being root and with no service either. On macOS, on Apple Silicon, without the
virtual machine that others need. On Android, in an application like any other, without root.
One program with a command line that will feel familiar to a Docker user.

![What is between a program and the processor: with a virtual machine, a second Linux, the machine and its hypervisor; with silobox, only silobox and the system](site/card.png)

There is [a page](https://pablosoage.github.io/silobox/) that shows it.

```powershell
silobox run --rm alpine echo hello
silobox run -d --name web -p 8080:80 nginx
silobox run --rm nanoserver:ltsc2025 cmd /c echo hello
silobox build -t my-app .
silobox compose up -d
```

> **Early work.** silobox has been tried on one Windows 11 PC, on Windows Server 2025, on Ubuntu 24.04 and 26.04, also on ARM, and on the
> Macs that GitHub lends, with macOS 15 and 26. Windows images also with Hyper-V, the virtual machine platform and WSL all turned off
> ([how](.github/workflows/without-hyper-v.yml)).

## What works

It runs two kinds of images, side by side:

- **Linux images** (x86-64), without being an administrator or turning anything on. Tried with Alpine,
  Debian, nginx, PostgreSQL, MariaDB, Redis, SQL Server, Java, Python, Node.js, Go and Wine, for
  Windows programs of 64 and 32 bits. Images of 32 bits too, with `--platform linux/386`
  ([test](tests/linux.ps1)).
- **Windows images**, for which Windows asks for an administrator and its `Containers` feature.

On Linux it runs Linux images with the kernel itself, with the same commands, those for the processor of the computer. What follows is for both unless it says otherwise.

On processors of ARM it also runs images for 32 bits (`--platform linux/arm/v7`), even on the newest ones, which can no longer run
those programs themselves: `silobox-arm` turns their code into that of the processor as it goes, without emulating a computer.
Tried with Alpine and Debian, and with Python, Perl, Node.js, Go and gcc in them ([test](tests/arm.sh)).

On **macOS** it runs Linux images for arm64, straight on the processor, without being an administrator. Tried with Alpine,
Debian, Ubuntu, nginx, PostgreSQL, Redis, Java, Python, Node.js and Go ([test](tests/mac.sh)). There are no graphics cards in
them, nor images for x86-64.

- **Images**: `pull`, `push`, `tag`, `images`, `history`, `rmi`, with downloads that resume; `login` for private
  registries, with the password kept by the system; `save` and `load` for files that Docker reads too, and those of Podman.
  Files `.sif` of Apptainer and SingularityCE are run as they are, in every system (`silobox run tool.sif`), and `save -o tool.sif`
  makes them from any image ([test](tests/sif.sh)). `trust add .sif --key FILE` only lets in those that somebody with that key has signed, of OpenPGP or
  PEM; `verify tool.sif --key FILE` checks one, and `sign --key FILE tool.sif` signs it with a private key in PEM. Encrypted ones are read
  too, by any user and without anything of the system, with the variables of Apptainer for the key, such as `APPTAINER_ENCRYPTION_PASSPHRASE`;
  what they have is then kept in your folder of silobox as it is. `save --encrypt` makes them. Apptainer reads those signatures and those files
  ([test](tests/sif-signed.sh)).
  `scan` looks for known flaws (CVE) in what an image has of Alpine, Debian, Ubuntu, Red Hat, Rocky, Alma and openSUSE, and in its packages of
  Python, npm, Java (Maven), Go, and Rust if built with `cargo auditable`. It asks [osv.dev](https://osv.dev), which is told the names and versions of the packages, and only when you run it.
  `--fail-on high` makes a script stop. Of distributions that are no longer looked after nobody tells ([test](tests/scan.sh)).
  `build` also takes `ADD` of repositories of git, `https://.../name.git#branch:folder`, and all a build can be in one:
  `build -t app https://.../name.git#branch:folder`. They are cloned in a container with the image `alpine/git`,
  and `--keep-git-dir` leaves the history too. `ADD --checksum` stops the build if what comes is not that file or that commit.
  `trust add ghcr.io/me --key cosign.pub` only lets in images from there that are signed with that key by
  [cosign](https://github.com/sigstore/cosign), and `verify` tells whether one is ([test](tests/trust.sh)).
- **Containers**: in the foreground, with a terminal (`-it`) or in the background (`-d`); `create`, `ps`,
  `logs`, `exec`, `cp`, `stop`, `kill`, `start`, `restart`, `rename`, `wait`, `rm`, `inspect`, `stats`;
  restart policies, health checks, memory and CPU limits, labels, and `events` to follow what happens to them.
  `attach` sees what one in the background writes. `top`, `diff` and `commit`
  look inside and keep the result; with Windows images, the last two once it has ended. In Linux ones `attach` also
  writes, and there are `pause`, `export`, `import` and `--tmpfs`. `inspect` gives the JSON that Docker does, and `--format` takes the same templates.
- **Network**: published ports, TCP and UDP, also ranges and any free one (`-P`, `port`), or no network at all.
  Containers with the same `--network NAME` find each other by theirs, and no others can reach them. One can be in
  several, and enter or leave while it runs (`network connect`, `disconnect`). Those of `network create --internal` reach
  nothing else: neither the internet nor this computer. In Compose files, `networks:` does the same
  ([Linux and macOS](tests/networks.sh), [Windows](tests/networks.ps1), [Windows images](tests/networks-images.ps1)).
  As root in Linux, `network create -d macvlan -o parent=eth0.20 --subnet 192.168.20.0/24 NAME` puts containers in the network of a card, or
  in a VLAN of it, each as one more computer; `ipvlan` too ([test](tests/lan.sh)).
  In Linux containers `ping` works too.
- **Packets**: `capture` saves the ones of a container, or the IPv4 ones of the computer, in a file for Wireshark,
  with no driver to install. In Linux containers `tcpdump` and `tshark` work too. As what their programs send goes
  through no wire, their packets are made from it: the data, its order and its time are real, but retransmissions,
  windows and the like are not there to be seen, and neither are the packets of the rest of the computer. On Linux
  the packets are real, and `capture` also has what the container says to itself.
- **Looking for what is slow**: `profile` tells which functions take the time in a Linux container, in any computer with
  AMD, Intel or ARM processors, without being an administrator and with nothing to install in the image. It is off until
  it is asked for (`run --profile FILE`, or `profile NAME` for one that already runs). It gives a summary, flame graphs, a
  comparison of two runs, and files for Perfetto, speedscope or whatever reads `perf script`
  ([Linux and macOS](tests/profile.sh), [Windows](tests/linux.ps1)). It takes samples, and
  on Linux, where it lets, it also reads the counters of the processor.
- **Looking for mistakes**: `valgrind` works in Linux containers on Windows, so it needs neither Linux nor an administrator:
  memory that is lost or used wrongly, threads that write the same (Helgrind, DRD), and what a cache would do (Cachegrind,
  Callgrind), which is simulated and not what the processor counts ([test](tests/linux.ps1)). So do `gdb` and `strace`, there and on macOS,
  also with programs of 32 bits and with those that already run: breakpoints, one instruction after another, what a
  program asks the system for, and a stop when a variable changes ([test](tests/debug.sh)).
  `silobox debug NAME` lets a debugger of outside look at a program of any Linux container, on Linux, Windows and macOS, with nothing in
  the image and no port in it: `target remote | silobox debug NAME` in gdb. It works for programs of 32 bits too, and the
  program goes on if the debugger is killed ([Linux](tests/debugger.sh), [Windows](tests/debugger.ps1)). Not for ARM of
  32 bits, nor without namespaces, as on Android.
- **Files**: shared folders and volumes, also read-only. Programs in Linux containers are told at once of what
  changes in them, also from Windows (`inotify`), so servers that reload on save do it.
- **Graphics cards**: `--gpus all`, with the driver of the computer; the image needs none. CUDA has been tried
  with two NVIDIA cards. Linux images need glibc for it, such as `debian` or `python:slim`: `nvidia-smi` and PyTorch,
  with `DataLoader`, several processes and NCCL between two cards, `llama.cpp`, and `ffmpeg` with NVENC and NVDEC, work in them, and
  `--gpus device=1` chooses the card. In Windows images, which have to be Server Core and not Nano Server, CUDA,
  `llama.cpp`, Vulkan, Direct3D 11, NVENC and the encoder of a Radeon have been tried. There `--gpus device=1` hides the
  other cards from the programs, but is not a barrier against one that wants to find them.
  **Vulkan** and **OpenGL** work in any Linux image, also in Alpine, and with the cards of NVIDIA and AMD that Windows
  has: the image needs the loader of Vulkan (`libvulkan1`), or Mesa for OpenGL 4.6. `llama.cpp` on Vulkan goes as fast
  as the one for Windows. Both draw in the windows of an X server, in the container or across a network, but not in the
  ones of Wayland. CUDA and Vulkan can share memory of the computer (`VK_EXT_external_memory_host`), but not of the card:
  the CUDA that NVIDIA makes for this does not take it.
  Some programs compile their CUDA code the first time, which can take a minute, and the driver keeps it in a folder
  that goes away with the container. A volume and `CUDA_CACHE_PATH` keep it, as in
  `-v nvcache:/nvcache -e CUDA_CACHE_PATH=/nvcache`: `llama.cpp` for Linux goes from 41 s to 1.4 s.
- **Knowing what an unknown program does** (Linux images): `run --audit FILE` writes whom it talks to and what it asks for, what it
  tells each device of USB or serial port, which files of the computer it reads, changes or deletes, which programs it runs and
  what it was not let do. `silobox audit FILE` prints what matters first: another firmware for a device, erasing it, or files that could be
  read and now look encrypted; `--html PAGE` makes a page. `FILE.pcapng` has all the bytes of the network and of USB, for
  Wireshark. Of what matters, it also has which functions of the program were running and the instructions there, and
  `FILE.code` keeps the code that it made in memory, to look at with Ghidra or the like. The program sees nothing different ([test](tests/audit.sh)), but it may know that it is in a container, so looking for
  that is told too. It goes with `--sandbox`, and `--usb` then opens only that device. With `--usb-only-read`, what
  would change a device, or is not known, does not reach it (Windows and macOS). In Linux it uses `--isolation kernel`, so without USB yet. A
  report with nothing in it does not prove that a program is safe, and what is encrypted is seen so.
  **Programs of Windows, on Windows itself**: `silobox audit --run FILE setup.exe` runs one in your session, without a container and
  without putting anything in it: Windows itself tells silobox what it does. So there are also the registry, the web before it is encrypted
  if the libraries of Windows do it, the memory of other programs, orders sent by hand to a disk (NVMe, SCSI, ATA) with which one it is, and
  what is left at the end that runs by itself. It needs an administrator; the program does not get those rights, unless with `--elevated`.
  With `--sandbox` it can write nowhere that matters ([test](tests/audit-run.ps1), on Windows Server 2025 with simulated USB). What
  it asks of a service that was already running is only seen by what is left.
  **And those of Linux, on Linux itself**: `sudo silobox audit --run FILE ./installer` runs it as you, not as root, and it is the kernel (its
  probes, and the monitors of USB and Bluetooth) who tells what it does and which of its functions asked for it, also after a `sudo` of its own.
  With `--sandbox` it writes only in files that go away with it, cannot speak with your other programs, and gets only the
  devices that `--device PATH` says. It needs a kernel with BTF, as those of all the large distributions, and Linux 6.2 for `--sandbox`. Opening
  a file costs 1.4 µs more, and what does not touch the system, nothing ([test](tests/audit-run.sh), with a simulated disk, USB and Bluetooth adapter).
  With `--open-tls` it also tells what goes encrypted by OpenSSL or GnuTLS, before it is: which pages it asks for, also in HTTP/2, and in the folder
  `FILE.plain` all that was said. Programs with a library of their own and without its names, such as browsers and those in Go or with rustls, are not seen so.
- **USB**: `--usb all`, `--usb 0403:6001` (its kind, and `:SERIAL` for only one) or `--usb 1-4` (where it is plugged)
  gives a device to a container, also if it is plugged in later. `silobox usb` lists them, with what a container would get of each.
  In Linux containers, `libusb`, `hidraw`, `/dev/ttyUSB0` and `/dev/ttyACM0` work on every system, and
  `--device COM3:/dev/ttyUSB0` gives a serial port by its name. Outside Linux the driver of the system goes on having what it
  uses: keyboards and controls give their reports, serial adapters are serial ports, and what has no driver, or
  WinUSB, is whole. `silobox usb take DEVICE` has the system leave one for the containers to have all of it, and `usb give` gives it
  back; they need an administrator, and in macOS so does the container. Windows images get all the devices of the same class, as
  Windows does it. In Android it is the user who lets silobox use each device, and there are no serial ports. Tried with
  simulated devices ([Windows](tests/usb.ps1), [Linux](tests/usb.sh), [macOS](tests/usb-mac.sh)) and, of the real ones, with
  a disk on Linux, only reading it. Cameras and sound have not been.
- **`--hardware`** (Linux) gives a container the hardware that is not USB, by its kind: `fpga` (Alveo cards, with the XRT of the
  computer if the image has none), `uio` (AXI of Zynq and Versal), `jtag`, `gpio`, `i2c`, `spi`, `serial`, `pwm`, `iio` and `vfio`, or only one of
  them with `gpio=gpiochip0`. `silobox hardware` lists what there is, and `x-hardware: [uio, gpio]` is the same in a Compose file. No root is
  needed if your user can open the files. An Alveo U250 and a U55C pass all of `xbutil validate` inside a container; the other buses have been tried
  with [simulated ones](tests/hardware/sim.c) ([test](tests/hardware.sh)), but for `serial`, `iio` and `vfio`, that have not.
- **`update`**: puts the newest version of silobox in the place of the one that you have, after checking its sum, and
  leaves all as it was if the new one does not run. `--check` only tells what it brings. silobox itself never looks for
  versions; `silobox-gui` does once a day, unless `SILOBOX_NO_UPDATE_CHECK` is set. In Android it only tells.
- `SILOBOX_MIRRORS=mirror.gcr.io` looks for the images of Docker Hub there first, and in Docker Hub if it does not have
  them; there can be several, with commas. Docker Hub limits how much is downloaded without an account.
- **`app`**: a program of another system, by itself: `silobox app setup.exe` on Linux and Android, with Wine, or
  `silobox app ./tool` for one of Linux on Windows. It sees its folder, the current one and those of the files that it is given, and keeps
  its settings in a volume. It has to be for the processor of the computer, except programs of Windows for Intel, of 32 and 64 bits, which
  run on ARM64 too: [Hangover](https://github.com/AndreRH/hangover) gives a Wine for ARM64 and translates only the program
  ([test](tests/apps.sh)). What
  an installer of Windows leaves is listed by `silobox app --installed`, and started with its path, `C:\...`. A package (`.deb`, `.rpm`, `.AppImage`) is installed the
  first time in an image of its own, and then its program is started. Applications of
  Android (`.apk`) are run on Linux, Windows and Android by [Android Translation Layer](https://gitlab.com/android_translation_layer/android_translation_layer), which
  is young: simple ones work, and most of those of the shops ask for something that it does not have yet. Windows are shown
  in the screen of the computer on Linux, and in one of silobox where programs of Linux do not know the screen, or with `--screen`:
  then the program does not see the other windows, nor what is written in them. What
  they play is heard, and they cannot listen. Programs
  of macOS for Intel are run on Linux and Windows by [Darling](https://www.darlinghq.org), as `silobox app ./jq-macos-amd64 . a.json`: each
  takes about 1 s to start. Those made with Java work too, and a script is of the system of what it has beside. An application can be given
  as its folder (`.app`), its disk (`.dmg`) or a `.zip`. The version of Darling that its authors have published shows windows empty, so silobox brings
  [one made from their source](https://github.com/PabloSoage/silobox/releases/tag/darling-20261230) without changes, until they publish the next.
  `SILOBOX_DARLING=FILE` says another: a `.zip` with its packages or a `.tar.zst` with its files. So far windows have been tried with an application
  made with Compose and with a small one of Cocoa.
- **`screen`**: a container of `run --screen` has a screen that is there also when nobody looks, and `app -d` leaves a program running in
  one. `silobox screen NAME` opens it in a window, `--web` in a browser of this computer (with an address that is good once), `--term` in the
  terminal, with its points where it knows pictures (kitty, sixel) and otherwise with halves of letters, and `--shot FILE` saves what it
  shows, for tests and scripts. `silobox screen ssh://USER@COMPUTER/NAME` opens that of another computer that has silobox. Closing it
  leaves the program as it was. Linux images; with `--gpus all` programs draw with the card there too. In the browser and in the terminal there is no
  sound ([test](tests/screen.sh)).
- **`ui`**: everything at a glance in the terminal, in the manner of [lazydocker](https://github.com/jesseduffield/lazydocker):
  projects, containers, images, volumes and networks, with logs, graphs of CPU and memory, programs and settings, and
  keys or the mouse to stop, start, open a shell, delete or free space. `watch` prints the same as JSON, a line each second.
  `silobox-gui` is a small window with the same, beside `silobox`.

  ![silobox ui in a terminal, with the containers on the left and graphs of one of them on the right](site/shots/ui.png)

- **`build`**: Dockerfiles with stages, cache, `.dockerignore`, `ARG`, `SHELL` and `HEALTHCHECK`. For
  Linux images also `RUN --mount`, here-documents, `ONBUILD`, `ADD` of addresses and archives (gzip,
  bzip2, xz and zstd), and `FROM scratch`. The Dockerfile, or an archive
  with all the files, can also come through the input: `silobox build -t NAME - < FILE`.
  Definition files of Apptainer are built too, in every system: `silobox build -t tool tool.def`, and `save -o tool.sif` for the image.
  They start from `docker`, `localimage` or `scratch`, with stages and `{{ values }}`. `%setup` and `%pre` are refused, because they would run in
  your computer and out of any container ([test](tests/def.sh)).
- **`compose`**: services that find each other by name, dependencies with conditions, volumes,
  secrets, configs and builds. Tried with projects of
  [awesome-compose](https://github.com/docker/awesome-compose), such as WordPress, Gitea, Django, Spring, ASP.NET, MongoDB with Express, and Elasticsearch with Kibana. What a file asks for and silobox cannot do is refused, or reported and left out.

## Install

You need 64-bit Windows 11 or Windows Server. Get `silobox.exe` from the
[releases](https://github.com/PabloSoage/silobox/releases), or build it with Rust 1.95 or later:
`cargo build --release`. That is all for Linux images.

For Windows images, which only administrators can run:

1. Turn on the `Containers` feature, from an administrator terminal. Windows may ask to restart.

   ```powershell
   dism.exe /Online /Enable-Feature /FeatureName:Containers /All
   ```

2. Check that all is well. This changes nothing, and returns 0 when nothing is missing:

   ```powershell
   silobox doctor
   ```

### On Linux

You need Linux for x86-64 or arm64 with kernel 5.13 or later, systemd, and two packages: in Debian and Ubuntu,
`sudo apt install uidmap passt`. Build silobox with `cargo build --release -p silobox` and put
`target/release/silobox` in your `PATH`. `silobox doctor` tells what is missing. Ubuntu 24.04 and later do not let
programs without a profile make containers without being root, and `doctor` prints the profile to add.

With an older Linux, from 4.18 on, nothing has to be installed, and `run --read-only` makes closed containers, which can
write in their volumes and in `--tmpfs`, and use the network of the computer. The others are made without namespaces, as on
Android, and are not closed, as [SECURITY.md](SECURITY.md) says. They need `silobox-guest`: the versions
that are published have it inside, so `silobox` is the only file to copy; from the source, `cargo build --release` in `crates/guest`, and
leave it beside `silobox` or say where it is in `SILOBOX_GUEST` when `silobox` is compiled. `SILOBOX_PLAIN=1` does the same where nobody can have namespaces. That is how it
has been tried in a cluster, without being root: with `--gpus all`, NCCL between the A100 of two nodes goes over InfiniBand
as fast as outside the containers, 11.6 GB/s.
Programs of MPI are started as with Apptainer, `srun --mpi=pmix silobox run --mine tool.sif` or with `mpirun` ([test](tests/mpi.sh)). With 32 processes in
4 nodes of that cluster, that takes 0.8 s, and 4.7 s or more with the SingularityCE 4.2 that is there; messages go at the same speed with both.

Where your folder is in a disk of the network, as in clusters, the first container of an image has it copied to `$TMPDIR` of
that computer, for the next ones to open its files quickly. `SILOBOX_NEAR` is another place for them, and `0` is none.

In a node of that cluster, against SingularityCE 4.2.2, with images that can only be read:

| | silobox | SingularityCE |
|---|---|---|
| Start and end | 115 ms | 539 ms |
| Python that imports many modules | 647 ms | 1,112 ms |
| 32 containers at once | 1.0 s | 4.4 s |
| Reading 1,244 files of the image | 19 ms | 18 ms |

For images of 32 bits on ARM, put `silobox-arm` there too: `cargo build --release` in `crates/arm`.

`silobox debug` needs `silobox-debug` beside `silobox`, also on Windows, as it runs in the containers:
`rustup target add x86_64-unknown-linux-musl` and `cargo build --release --target x86_64-unknown-linux-musl` in
`crates/debugger`. On ARM, also on a Mac, it is `aarch64` in both.

### On Android

You need Android 12 or later, for arm64 or x86-64. [`crates/android/build.sh`](crates/android/build.sh) makes the application, which has
the same window as `silobox-gui` and a terminal. It needs no root, no virtual machine and no other application. Tried only in
emulators of x86-64 with Android 12, 15 and 17, with Alpine, Debian with `apt`, gcc, Python, Go, nginx and Wine ([test](tests/android/containers.sh)); the programs of arm64 have been
tried on Linux. Containers go on with the application out of sight. `Open`, or opening or sharing an `.apk` or a program of
Windows with it from another application, runs it with `silobox app`, after asking. In containers:

- Programs are not closed: they can do what the application can. Do not run what you would not install.
- There are no limits of memory or CPU, no networks of their own (each container has another address of the telephone itself), and
  programs see the processes of the other containers.
- Ports below 1024 can only be published at others from 1024 on, as in `-p 8080:80`.

### On macOS

You need a Mac with Apple Silicon and macOS 15 or later. Build silobox with `cargo build --release -p silobox -p silobox-gui`
and put `target/release/silobox` in your `PATH`. There is nothing else to install, and `silobox doctor` says whether all is well.

## Use

`silobox help` lists the commands, and `silobox help run` (or `exec`, `build`, `compose`) their
options. Some things differ from Docker:

- **There is no service.** Each container in the background is looked after by a small hidden
  `silobox` process. After Windows restarts, containers stay stopped until `silobox start`, unless
  you run `silobox startup on` once: then those with `--restart always` start when you sign in. It is
  only a shortcut in your Startup folder. For those of Windows images it is a scheduled task, with
  `--platform windows`; it runs a copy of silobox that only administrators can change, so turn it on again after updating.
  On Linux it is a unit of systemd, of your user, and on macOS an agent of your user.
- **`silobox linux`** runs commands of Linux in the current folder, from any terminal: `silobox linux grep -r text .`,
  `dir | silobox linux sort`, or a shell with nothing more. It is a Debian (`--distro` for another image) that stays, so
  what you install with `apt` is there the next time. It sees your disks, with your rights.
- `--cap-add SYS_ADMIN` lets the programs of a Linux image mount `tmpfs`, `proc`, `overlay` and other folders of the
  container, and make spaces of names, which on Windows and macOS are only seen inside it.
- **`--sandbox`** closes a container as much as silobox can, for what you do not trust: its files cannot be changed,
  but for `/tmp` and its volumes; it has no network, or only internal ones; no capabilities, devices nor way to get more
  rights; and 512 processes at most. `x-sandbox: true` in a Compose file. It is not a virtual machine: the kernel is still
  shared ([test](tests/sandbox.sh), [ways out that are tried](tests/escape.c)). With Windows images it is the same, but that they
  get folders of the computer only with `:ro`, and Windows does not let them `ping`, though the rest of the network goes ([test](.github/workflows/containers.yml)). Parts of it go alone too: `--read-only`, `--pids-limit` and
  `--security-opt no-new-privileges`, with Linux images. So does `--init`.
- **`--mine`** is the other end, for programs you do trust and want close: they run as you, in the folder where you are, with
  your own folder and, on Linux, the network, the name and `/dev/shm` of the computer and the variables of Slurm and MPI. It is what Apptainer does by
  itself: `silobox run --mine tool.sif` ([test](tests/mine.sh)).
- **`--isolation kernel`**, on Linux with an x86-64 processor, goes further: the programs of the container do not reach
  the kernel. Their system calls are served by silobox, with the engine that runs Linux images where there is no Linux, in
  processes that can hardly do anything. There is still no virtual machine. It takes no devices, graphics cards nor programs of
  32 bits; pipes, new processes and files in shared folders go slower ([test](tests/linux.sh), with
  `ISOLATION=kernel`). It needs the silobox for `x86_64-unknown-linux-musl`, which is the one that is published.
- **`--isolation vm`** (or `hyperv`, as Docker calls it on Windows) is for when a kernel of its own is wanted, and is the only case with a
  virtual machine: a small one, of silobox, for that container alone, on the hypervisor that the system has. On Windows that is the Windows Hypervisor Platform, a feature that
  has to be on, and no administrator is needed; on Linux, KVM. Only x86-64, and Linux images. Nothing else of silobox needs it. Ports, volumes, folders, limits, `exec`,
  `logs`, `pause`, `diff` and `stop` are as in the others ([test](tests/machines.sh)). It has 4 GB of memory if `-m` does not say otherwise, that are only taken from the
  computer as they are used, and a disk of up to 256 GB for what it changes, the same. Not yet: graphics cards, devices, `--audit`, `--profile`, `--screen`, `--proxy`,
  `--mine`, IPv6, nor seeing other containers by their addresses. What it changes is only saved when it ends. Its Linux protects programs from others against the faults
  of processors, which makes each call slower; if all in the container is trusted, `--security-opt mitigations=off`. It needs `silobox-kernel` and `silobox-machine`
  beside silobox, as they are published.
- **Names and proxies that programs do not know about** ([test](tests/way.sh), [Windows images](tests/way-images.ps1)). `--dns-rule '*.example.com=10.0.0.5'` changes
  what a name is, and `=none` takes it away. `--proxy socks5://user:password@host:1080`, or `http://`, sends by a proxy all that a
  container says to the outside: nothing has to be set in it, the proxy looks for the names, and if it does not answer, nothing goes out in another way.
  `--proxy @FILE` reads it from a file, so that the password is not in the command, and `--no-proxy` says what goes without it. In a Compose file, `x-dns-rule`,
  `x-proxy` and `x-no-proxy`. A proxy only takes connections: other packets, such as the ones of QUIC, are refused, and programs go on with
  TCP. What stays in this computer (other containers, `host.docker.internal`) does not go by it. The rules do not see questions
  over TLS or HTTPS. On Linux it needs nftables in the kernel. Not with `--network host`. Without
  namespaces, as on Android, programs go by the proxy too, but nothing would stop one that wanted to go out in another way.
  In Windows images a silobox runs in the container for this, as `LocalService`, and its connections come out by a pipe.
- **The options of Docker for Linux**, such as `--ulimit`, `--shm-size`, `--sysctl`, `--cpuset-cpus`, `--cap-add`, `--dns-option` or
  `--network host`, are also for Linux images on Windows and macOS (`--dns` and `--dns-search` for Windows images too). There, `--memory-swap` does nothing and it is said,
  `--device` is only for USB and serial ports, `--cpuset-cpus` changes on macOS only what programs are told, and with
  `--network host` programs reach what listens in the computer and the other way, but still see an interface of their own.
  On Linux, as root it also works, with its files in `/var/lib/silobox`. `--gpus` has been tried with
  NVIDIA, in WSL and, without namespaces, in a cluster.
- **Linux or Windows.** If an image exists for both, silobox takes the Linux one, unless told
  `--platform windows`.
- **On macOS**, the same as on Windows holds for Linux images. Limits of memory are looked at every few
  milliseconds, so a program can go over for an instant. Programs that are not position-independent, such as the ones of Go and
  the official Node.js, are translated as they run: calculating in them can go slower, and those of Alpine do not need it.
- **What a Linux container changes in its files** is saved when it ends and, on Windows, macOS and with `--isolation kernel`, also every few seconds
  while it runs (from 5 up to a minute or more, if there is much to write). So if all of silobox is killed, or the computer loses its power, only what was
  changed since the last time is lost. Of volumes and folders, only the last things that no program had
  asked to have in the disk (`fsync`), as in Linux.
- **Windows images must match your Windows.** They share the kernel, so silobox picks the variant for your
  version, and an image for a newer Windows does not run.
- **Shared folders and users.** Images such as Nano Server run as `ContainerUser`, who cannot open
  folders that belong only to you. Use `-u ContainerAdministrator`, or allow it on the folder.
  Volumes have no such problem.
- **In `-v`, a bare name is a volume** and a folder needs a path: `-v data:C:\data`,
  `-v .\code:C:\src:ro`.
- **`volume create`** takes `--label`, and `-o type=none -o o=bind -o device=FOLDER` for a volume whose files are in
  another folder, also in `compose` (`driver_opts`). That folder outlives the volume. If it is empty, it starts with what a
  Linux image has there. `-o type=tmpfs` is for files that go with the last container that has it: they are in memory on Linux, and in
  a folder on Windows and macOS, where a size does nothing. And `type=nfs` and `type=cifs` (`-o o=addr=…,username=…,password=…`) are
  folders of other computers, mounted while some container has them ([tests](tests/mounts.sh)): on Linux by root, on macOS without a
  password, and on Windows only `cifs`. Deleting the volume does not touch them. The password is kept in a file that only you read.
- **Published ports** open on every address of the computer. For Linux images, `-p 127.0.0.1:8080:80`
  opens one only there.
- **`--cpus` is approximate** below one processor: Windows may give less than what is asked.
- **Over SSH**, on Windows, Linux containers work as in a window, also with `--gpus`.

Linux images and containers are kept in `%LOCALAPPDATA%\silobox`, and Windows ones in
`%ProgramData%\silobox`. On Linux, in `~/.local/share/silobox`, and on macOS in
`~/Library/Application Support/silobox`. `silobox prune` frees what no image needs. The network
of Windows containers is called `silobox` and lasts until Windows restarts. With `SILOBOX_TIMINGS` set, silobox prints how
many milliseconds each step takes.

## Speed

Programs run on the kernel and the CPU of the computer, with nothing in between. On a Ryzen 9
9950X3D, `silobox run --rm alpine true` gives the prompt back in 0.07 s, with network (median of 40), and Redis
answers more than 350,000 `SET` a second to `redis-benchmark` in its container. Starting Nano Server,
running `cmd /c exit 0` and getting the prompt back takes 0.6 s without network and 0.7 s with it
(medians of 5). The first start of an image also unpacks it, which for Server Core
(2.4 GB to download) takes about two minutes.

On Linux, next to Docker in the same machine of GitHub (Ubuntu 26.04 on an AMD EPYC 9V45, medians of 20 for the first three, of 5
for the rest, and one turn of ending, Redis and `iperf3`). Where both are the kernel of Linux at work, they do the same:

| | silobox | Docker |
|---|---:|---:|
| Run a program and delete the container, with network | 31 ms | 179 ms |
| The same, without network | 24 ms | 119 ms |
| Another program in a container that is up (`exec`) | 4 ms | 35 ms |
| End a container that does not heed | 156 ms | 253 ms |
| 1 M reads and 1 M writes of a byte (`dd`) | 0.66 s | 0.65 s |
| 500 programs | 0.11 s | 0.10 s |
| 500 `fork` | 0.06 s | 0.06 s |
| 200 pipelines of three | 0.10 s | 0.09 s |
| 2,000 files: write, read and delete | 0.15 s | 0.16 s |
| The same in a folder of the computer | 0.11 s | 0.12 s |
| Redis, `SET` / `GET` a second | 102,000 / 101,000 | 104,000 / 102,000 |
| Redis, 16 at a time | 1.14 M / 1.41 M | 1.08 M / 1.31 M |
| `iperf3` to a published port | 45 Gbit/s | 41 Gbit/s |
| Only calculating | 1.07 s | 1.04 s |

With `--isolation kernel` the programs do not reach the kernel, which Docker alone does not offer. gVisor does, without a virtual
machine either. This is next to it, as Docker runs it (release 20261229, with its usual settings), in another machine of GitHub
(AMD EPYC 9V74) and with the same medians ([test](.github/workflows/compare.yml)):

| | silobox, isolated | gVisor | Docker, not isolated |
|---|---:|---:|---:|
| Run a program and delete the container, with network | 28 ms | 274 ms | 261 ms |
| Another program in a container that is up (`exec`) | 3 ms | 29 ms | 43 ms |
| 1 M reads and 1 M writes of a byte (`dd`) | 0.50 s | 7.46 s | 1.13 s |
| 500 programs | 0.13 s | 0.57 s | 0.12 s |
| 500 `fork` | 0.13 s | 0.69 s | 0.06 s |
| 200 pipelines of three | 0.24 s | 1.10 s | 0.10 s |
| 2,000 files: write, read and delete | 0.03 s | 0.16 s | 0.16 s |
| The same in a folder of the computer | 0.31 s | 0.37 s | 0.13 s |
| Redis, `SET` / `GET` a second | 197,000 / 208,000 | 32,000 / 33,000 | 87,000 / 88,000 |
| Redis, 16 at a time | 1.10 M / 1.47 M | 0.46 M / 0.51 M | 0.92 M / 1.15 M |
| `iperf3` to a published port | 26 Gbit/s | 26 Gbit/s | 34 Gbit/s |
| Only calculating | 1.43 s | 1.43 s | 1.43 s |

On Windows, next to Docker Desktop 4.96.1 with WSL 2 in the same laptop (i7-10870H, in a power plan
that keeps it slow, so only compare one column with the other; medians of 4 or 5 turns, one of each at
a time):

| | silobox | Docker Desktop |
|---|---:|---:|
| Run a program and delete the container | 0.57 s | 1.48 s |
| 5 M reads and 5 M writes of a byte (`dd`) | 6.5 s | 8.0 s |
| 2,000 programs | 3.0 s | 4.9 s |
| 2,000 `fork` | 0.96 s | 2.5 s |
| 1,000 pipelines of three | 2.9 s | 3.7 s |
| 2,000 files: write, read and delete | 0.20 s | 0.53 s |
| The same in a folder of Windows | 7.5 s | 72 s |
| 256 MB: write, read and delete | 0.54 s | 0.59 s |
| The same in a folder of Windows | 0.73 s | 21 s |
| Redis, `SET` / `GET` a second | 33,000 / 31,000 | 24,000 / 24,000 |
| Redis, 16 at a time | 193,000 / 241,000 | 186,000 / 231,000 |
| Only calculating | 17.4 s | 17.6 s |

[`tests/speed.sh`](tests/speed.sh) measures it at every change.

## Safety

Containers share the kernel with the computer, except with `--isolation vm`, so they are not a boundary as strong as a virtual machine.
Do not run hostile code in them.

On Windows, the programs of a Linux container run in processes that it does not let open any file, registry
key, network connection or program of the computer: they have a restricted token of an application
container, the lowest integrity and no privileges. All they can use is what silobox does for them.

With `--gpus` the driver of Windows runs in them too, and it needs more: then they can also read the files and the
settings of Windows that any isolated application can, which are the ones of the system and not yours.

On macOS they run in the sandbox of the system, which denies them files, connections, programs and even knowing which
others there are, also if they ask macOS itself instead of silobox ([test](tests/outside.c)). For the code to be where Linux
has it, macOS does not shuffle the addresses of these processes.

On Linux a container has namespaces of its own, and its root is a user without any right in the computer. It has the
14 capabilities of Docker and its filter of system calls. Nothing of silobox runs as root, except `newuidmap` and
`newgidmap` of the distribution when it starts.

On Windows and macOS, they share memory with a process that serves them, so a program written to attack silobox could take
that one over. It cannot open anything of the computer either, except the network, and not even that with
`--network none`. Nothing that it says that is code reaches other containers. What it needs of
your files it asks from the `silobox` process that you started, which never sees that memory, and only
opens what is in the folders given with `-v`, without following links out of them.

## How it works

One front end (images, layers, command line) over engines:

| Engine | Runs | How | State |
|---|---|---|---|
| `windows` | Windows images | process isolation in the Windows kernel, through the Host Compute Service, as Docker does | works |
| `native` | Linux images, on Linux | namespaces, control groups and overlayfs of the kernel, with networks through `pasta` | works |
| `linux` | Linux images, on Windows (x86-64) and macOS (arm64) | the program's code runs directly on the CPU in a process of the system; its system calls are served by silobox | works |
| `machine` | Linux images with `--isolation vm`, on Windows and Linux (x86-64) | the `native` engine, with a Linux of its own, in a small virtual machine on the hypervisor of the system | works |

The aims, in order: speed, measured against Docker on native Ubuntu on the same machine; access to
hardware; and compatibility with OCI images and the Docker command line.

## Related projects

- [Elfo](https://github.com/erycson/Elfo) runs Linux images on Windows by translating system calls.
- [LiteBox](https://github.com/microsoft/litebox) is a library OS that can run Linux programs on Windows.
- [hcsshim](https://github.com/microsoft/hcsshim) is the Go library containerd and Docker use to reach HCS.

## Windows images

Windows base images come from Microsoft under their own license. silobox does not ship them.
On Windows 11, Microsoft allows process-isolated containers
[for development and testing only](https://learn.microsoft.com/en-us/virtualization/windowscontainers/about/faq).

## Support

This is made in spare time and given away. If it is useful to you, you can
[buy me a coffee on Ko-fi](https://ko-fi.com/pablosoage) or
[sponsor me on GitHub](https://github.com/sponsors/PabloSoage). Nothing is locked behind it.

[![Ko-fi](https://img.shields.io/badge/Ko--fi-FF6433?style=for-the-badge&logo=kofi&logoColor=white)](https://ko-fi.com/pablosoage)
[![GitHub Sponsors](https://img.shields.io/badge/GitHub_Sponsors-EA4AAA?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/PabloSoage)

## License

[GPL-3.0-or-later](LICENSE)
