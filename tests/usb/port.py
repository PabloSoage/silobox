"""A serial port that gives back all that it gets. It is called /dev/cu.test: only for a Mac that is
used for nothing else, and as root."""
import os
import pty
import tty

ours, theirs = pty.openpty()
tty.setraw(theirs)
name = os.ttyname(theirs)
os.chmod(name, 0o666)
if os.path.lexists("/dev/cu.test"):
    os.unlink("/dev/cu.test")
os.symlink(name, "/dev/cu.test")
print("ready", name, flush=True)
while True:
    data = os.read(ours, 4096)
    while data:
        data = data[os.write(ours, data):]
