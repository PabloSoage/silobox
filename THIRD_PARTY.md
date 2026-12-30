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

The libraries that silobox is built with, and their licenses, are in `Cargo.lock`.
