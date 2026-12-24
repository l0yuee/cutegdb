# Enables breakpoints that cutegdb held back because their address was not mapped, as soon as
# the library they are in is loaded: before its constructors run, and also for libraries that
# the program opens later with dlopen.
import os

import gdb

# Breakpoint number -> (address, (library path, base, image hash) or None for an absolute address).
_cutegdb_deferred = {}


def _cutegdb_verified_ranges(path, base, expected):
    # Only a local inferior has mappings we can check here. For other targets the Rust side
    # verifies the module at the next stop. Check the file we actually opened against /proc.
    inferior = gdb.selected_inferior()
    if getattr(getattr(inferior, "connection", None), "type", None) != "native" or not os.path.isfile(path):
        return ()
    with open(path, "rb") as image:
        info = os.fstat(image.fileno())
        device = (os.major(info.st_dev), os.minor(info.st_dev))
        ranges = []
        bases = set()
        with open("/proc/%d/maps" % inferior.pid, encoding="ascii", errors="replace") as mappings:
            for line in mappings:
                area, _, offset, dev, inode = line.split(maxsplit=5)[:5]
                if int(inode) != info.st_ino or tuple(int(n, 16) for n in dev.split(":")) != device:
                    continue
                start, end = (int(n, 16) for n in area.split("-"))
                ranges.append((start, end))
                if int(offset, 16) == 0:
                    bases.add(start)
        if bases != {base}:
            return ()
        # Same FNV-1a as symbols::image_hash, including images with no build id.
        value = 0xCBF29CE484222325
        for chunk in iter(lambda: image.read(65536), b""):
            for byte in chunk:
                value = ((value ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        return ranges if value == expected else ()


def _cutegdb_in_place(address, module, checked):
    if module is None:
        try:
            gdb.selected_inferior().read_memory(address, 1)
            return True
        except (gdb.error, gdb.MemoryError):
            return False
    # After a restart another library can be at the address before this one is loaded.
    name = gdb.solib_name(address)
    if name is None or os.path.realpath(name) != os.path.realpath(module[0]):
        return False
    if module not in checked:
        checked[module] = ()
        checked[module] = _cutegdb_verified_ranges(*module)
    return any(start <= address < end for start, end in checked[module])


def _cutegdb_arm(_event=None):
    # Several breakpoints can share one library. Never reuse its identity across loader events.
    checked = {}
    for number, (address, module) in list(_cutegdb_deferred.items()):
        try:
            if not _cutegdb_in_place(address, module, checked):
                continue
        except (gdb.error, OSError, ValueError):
            continue
        for breakpoint in gdb.breakpoints():
            if breakpoint.number == number:
                breakpoint.enabled = True
        del _cutegdb_deferred[number]


gdb.events.new_objfile.connect(_cutegdb_arm)
