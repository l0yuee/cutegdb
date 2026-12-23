# Enables breakpoints that cutegdb held back because their address was not mapped, as soon as
# the library they are in is loaded: before its constructors run, and also for libraries that
# the program opens later with dlopen.
import os

import gdb

# Breakpoint number -> (address, path of the library it was set in, or None for any mapping).
_cutegdb_deferred = {}


def _cutegdb_in_place(address, path):
    if path is None:
        try:
            gdb.selected_inferior().read_memory(address, 1)
            return True
        except (gdb.error, gdb.MemoryError):
            return False
    # After a restart another library can be at the address before this one is loaded.
    name = gdb.solib_name(address)
    return name is not None and os.path.realpath(name) == os.path.realpath(path)


def _cutegdb_arm(_event=None):
    for number, (address, path) in list(_cutegdb_deferred.items()):
        try:
            if not _cutegdb_in_place(address, path):
                continue
        except gdb.error:
            continue
        for breakpoint in gdb.breakpoints():
            if breakpoint.number == number:
                breakpoint.enabled = True
        del _cutegdb_deferred[number]


gdb.events.new_objfile.connect(_cutegdb_arm)
