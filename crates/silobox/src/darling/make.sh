# Makes the library that goes before those of Darling, with its own ones beside.
set -e
root=/usr/libexec/darling
# The one of Mesa with another name, and one with its name that has all of it.
mkdir /egl
cp -L /usr/lib/x86_64-linux-gnu/libEGL.so.1 /egl/libEGL-real.so.1
patchelf --set-soname libEGL-real.so.1 /egl/libEGL-real.so.1
clang -shared -fPIC -O2 -o /egl/libEGL.so.1 -Wl,-soname,libEGL.so.1 /egl.c /egl/libEGL-real.so.1
mkdir -p /made/usr/lib
cat /instead.c /newer.c > /all.c
clang -target x86_64-apple-macos10.12 -O2 -c /all.c -o /made.o
# The versions of the libraries of Darling are newer than what is asked for, and it says so for each.
ld64.lld -dylib -undefined dynamic_lookup -arch x86_64 -platform_version macos 10.12 10.12 \
    -current_version 9999 -compatibility_version 45 -o /made/usr/lib/libmore.dylib -install_name /usr/lib/libmore.dylib /made.o \
    -syslibroot $root $root/usr/lib/libobjc.A.dylib $root/usr/lib/libSystem.B.dylib 2>/log || { cat /log; exit 1; }
