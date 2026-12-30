# Makes the libraries that Darling does not have, or not whole, with its own ones beside.
set -e
root=/usr/libexec/darling frameworks=/System/Library/Frameworks
core="$root$frameworks/Foundation.framework/Versions/C/Foundation $root$frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
kit=$frameworks/AppKit.framework/Versions/C media=$frameworks/MediaPlayer.framework/Versions/A
library() { # what it is made of, where it goes, and what else it is linked with
    clang -target x86_64-apple-macos10.12 -O2 -c "$1" -o /made.o; from=$2; shift 2
    # The versions of the libraries of Darling are newer than what is asked for, and it says so for each.
    ld64.lld -dylib -undefined dynamic_lookup -arch x86_64 -platform_version macos 10.12 10.12 \
        -current_version 9999 -compatibility_version 45 -o "/made$from" -install_name "$from" /made.o "$@" \
        -syslibroot $root $root/usr/lib/libobjc.A.dylib $root/usr/lib/libSystem.B.dylib 2>/log || { cat /log; exit 1; }
}
# The one of Mesa with another name, and one with its name that has all of it.
mkdir /egl
if [ -e /usr/lib/x86_64-linux-gnu/libEGL.so.1 ]; then
    cp -L /usr/lib/x86_64-linux-gnu/libEGL.so.1 /egl/libEGL-real.so.1
    patchelf --set-soname libEGL-real.so.1 /egl/libEGL-real.so.1
    clang -shared -fPIC -O2 -o /egl/libEGL.so.1 -Wl,-soname,libEGL.so.1 /egl.c /egl/libEGL-real.so.1
fi
if [ -e "$root$media/MediaPlayer" ]; then
    # The newer ones have all the rest.
    mkdir -p /made/usr/lib
    { sed '/^\/\/ Those that look for names/,$d' /instead.c; cat /newer.c; } > /all.c
    library /all.c /usr/lib/libmore.dylib
    exit
fi
mkdir -p /made/usr/lib /made$kit /made$media
library /instead.c /usr/lib/libmore.dylib
library /media.m $media/MediaPlayer $core
# This one gives all that the one of Darling has too, that gets another name as long as its own.
library /appkit.m $kit/AppKi1 -reexport_library $root$kit/AppKit $core
sed "s#$kit/AppKit#$kit/AppKi0#g; s#$kit/AppKi1#$kit/AppKit#g" /made$kit/AppKi1 > /made$kit/AppKit
rm /made$kit/AppKi1
sed "s#$kit/AppKit#$kit/AppKi0#g" $root$kit/AppKit > /made$kit/AppKi0
chmod 755 /made$kit/*
# Java looks for it where macOS has it now, and Darling has it where it was.
ln -s JavaVM.framework/Versions/A/Frameworks/JavaRuntimeSupport.framework /made$frameworks/
