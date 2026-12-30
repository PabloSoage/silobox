# Work of others in silobox

- `crates/engine-linux/src/vulkan.txt`, the names of the functions of Vulkan and the kind of each argument, is made
  from [`vk.xml`](https://github.com/KhronosGroup/Vulkan-Docs), Copyright The Khronos Group Inc., under Apache-2.0 or
  MIT.
- `crates/profile/src/calls-*.txt`, the names and numbers of the system calls, are taken from the headers of Linux (`unistd.h`).
- `crates/engine-native/src/seccomp/table.rs`, what a container can ask Linux for, is made from the seccomp profile of
  [Docker](https://github.com/moby/profiles), Copyright 2013-2018 Docker, Inc., under Apache-2.0.
- `silobox-kernel`, that comes beside silobox for `--isolation vm`, is [Linux](https://www.kernel.org) 6.18.71, without changes, under
  GPL-2.0. Its source, its configuration and how it is made are in the version `kernel-6.18.71-1` of this repository.
- `silobox-gui` carries the fonts of [egui](https://github.com/emilk/egui): Hack (MIT and Bitstream Vera), Noto Emoji
  (OFL-1.1), Ubuntu Light (Ubuntu font licence 1.0) and emoji-icon-font (MIT).
- `silobox app` downloads, on ARM64, [Hangover](https://github.com/AndreRH/hangover) (Wine, LGPL-2.1) from its authors, and
  [FEX](https://github.com/FEX-Emu/FEX) 2612.1, under MIT, that `.github/workflows/fex.yml` makes from its source with the change in
  `crates/arm/fex/entry.patch`. That source and the licences of its parts are in the version `fex-2612.1-1` of this repository.
- `silobox app` downloads [Darling](https://github.com/darlinghq/darling), under GPL-3.0 and the licences of its parts, for the programs of
  macOS. `.github/workflows/darling.yml` makes it from its source without changes, and publishes that source and the licences beside it. It is
  not a release of its authors.

The libraries that silobox is built with, and their licenses, are in `Cargo.lock`.
