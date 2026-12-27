"""Memory of a card that a process gives to another as a descriptor, as NCCL does.

It needs nothing but the driver. Says "shared: 0 wrong" when all is well.
"""

import ctypes as c
import os
import socket

SIZE = 2 << 20
DESCRIPTOR = 1
wrong = 0


def check(what, good):
    global wrong
    if not good:
        wrong += 1
        print("wrong:", what, flush=True)


def card():
    cuda = c.CDLL("libcuda.so.1")
    device, context = c.c_int(), c.c_void_p()
    assert cuda.cuInit(0) == 0
    assert cuda.cuDeviceGet(c.byref(device), 0) == 0
    assert cuda.cuDevicePrimaryCtxRetain(c.byref(context), device) == 0
    assert cuda.cuCtxSetCurrent(context) == 0
    return cuda


def put(cuda, memory):
    """Gives an address to some memory of the card."""
    place, none, size = c.c_ulonglong(), c.c_ulonglong(0), c.c_size_t(SIZE)
    assert cuda.cuMemAddressReserve(c.byref(place), size, c.c_size_t(0), none, none) == 0
    assert cuda.cuMemMap(place, size, c.c_size_t(0), memory, none) == 0
    who = (c.c_int * 3)(1, 0, 3)
    assert cuda.cuMemSetAccess(place, size, who, c.c_size_t(1)) == 0
    return place


def fill(cuda, place, value):
    assert cuda.cuMemsetD32_v2(place, c.c_uint(value), c.c_size_t(SIZE // 4)) == 0
    assert cuda.cuCtxSynchronize() == 0


def last(cuda, place):
    value = c.c_uint()
    end = c.c_ulonglong(place.value + SIZE - 4)
    assert cuda.cuMemcpyDtoH_v2(c.byref(value), end, c.c_size_t(4)) == 0
    return value.value


here, there = socket.socketpair()
child = os.fork()
if child == 0:
    cuda, memory = card(), c.c_ulonglong()
    _, (number,), _, _ = socket.recv_fds(there, 1, 1)
    check("taking it", cuda.cuMemImportFromShareableHandle(c.byref(memory), c.c_void_p(number), DESCRIPTOR) == 0)
    os.close(number)
    place = put(cuda, memory)
    check("what the other wrote", last(cuda, place) == 0xBEEF)
    fill(cuda, place, 0xCAFE)
    there.send(b"x")
    os._exit(wrong)

# So that waiting for a child that has failed ends.
there.close()
cuda, memory, number = card(), c.c_ulonglong(), c.c_int()
# Of the kind that there is, to be shared, and in the first card.
wanted = c.create_string_buffer(bytes((c.c_int * 8)(1, DESCRIPTOR, 1, 0)), 32)
check("making it", cuda.cuMemCreate(c.byref(memory), c.c_size_t(SIZE), wanted, c.c_ulonglong(0)) == 0)
check("sharing it", cuda.cuMemExportToShareableHandle(c.byref(number), memory, DESCRIPTOR, c.c_ulonglong(0)) == 0)
place = put(cuda, memory)
fill(cuda, place, 0xBEEF)
socket.send_fds(here, [b"m"], [number.value])
os.close(number.value)
here.recv(1)
check("what the other wrote then", last(cuda, place) == 0xCAFE)
wrong += os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
print(f"shared: {wrong} wrong")
