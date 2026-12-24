#!/usr/bin/env python3
"""Scripted MI peer. A second request releases a held reply, without timing sleeps."""

import re
import sys

scenario = sys.argv[-1]
pc = 0x8000
steps = reads = evaluations = 0
held = None
temporary = 10
deleted = []


def send(record):
    print(record, flush=True)


def stopped(reason):
    send(f'*stopped,{reason},thread-id="1",frame={{addr="{pc:#x}",arch="i386:x86-64"}}')


def fail_resume(token):
    send(r'&"Cannot insert breakpoint 17.\n"')
    send(token + '^error,msg="Command aborted."')


for request in sys.stdin:
    token, command = re.fullmatch(r"([0-9]+)(-.+)", request.rstrip()).groups()
    reply = token + "^done"
    if command in ("-fixture-start", '-interpreter-exec console "starti"'):
        send('=thread-group-started,id="i1",pid="42"')
        stopped('reason="breakpoint-hit",bkptno="3"')
    elif command == "-fixture-exit":
        send('=thread-group-exited,id="i1"')
    elif command.startswith("-break-insert -t "):
        temporary += 1
        reply += f',bkpt={{number="{temporary}"}}'
    elif command.startswith("-break-delete "):
        deleted.append(command.split()[-1])
    elif command == "-fixture-deletions":
        reply += f',ids="{",".join(deleted)}"'
    elif command == "-exec-continue" and scenario == "run-to":
        pc += 1
        send(token + "^running")
        send('*running,thread-id="all"')
        if temporary == 15:
            stopped('reason="signal-received",signal-name="SIGUSR1"')
        else:
            stopped(f'reason="breakpoint-hit",bkptno="{temporary}"')
            send(f'=breakpoint-deleted,id="{temporary}"')
        continue
    elif command in (
        "-exec-continue",
        "-exec-next",
        '-interpreter-exec console "continue"',
        '-interpreter-exec console "next"',
    ):
        pc += 1
        if scenario != "reply-first":
            send('*running,thread-id="all"')
        if scenario == "instant":
            stopped('reason="end-stepping-range"')
            held = token + "^running"
            continue
        if scenario != "notify-first":
            reply = token + "^running"
        if scenario.startswith("late-"):
            send(reply)
            if scenario == "late-quiet":
                held = token
            else:
                fail_resume(token)
            continue
    elif command == "-fixture-release":
        if scenario == "late-quiet":
            fail_resume(held)
        elif held is not None:
            send(held)
        else:
            if scenario == "reply-first":
                send('*running,thread-id="all"')
            stopped('reason="end-stepping-range"')
        held = None
    elif command == "-fixture-count":
        reply += f',steps="{steps}"'
    elif command == "-data-list-register-names":
        reply += ',register-names=["rip","xmm0","ymm1","zmm2"]'
    elif command.startswith("-data-list-register-values"):
        # Successive steps change the lowest bit and then the highest bit.
        low = int(steps > 0)
        high = (1 << 127) if steps > 1 else 0
        values = [
            hex(pc),
            f"{{uint128 = {low | high:#x}}}",
            f"{{v2_int128 = {{{low:#x}, {high:#x}}}}}",
            f"{{v4_int128 = {{{low:#x}, 0x0, 0x0, {high:#x}}}}}",
        ]
        records = [f'{{number="{i}",value="{v}"}}' for i, v in enumerate(values)]
        reply += ",register-values=[" + ",".join(records) + "]"
    elif command.startswith("-data-read-memory-bytes"):
        reads += 1
        reply += ',memory=[{begin="0x8000",offset="0x0",contents="90909090"}]'
        if scenario == f"cancel-read-{reads}":
            held = reply
            send("waiting for input release")
            continue
    elif command.startswith("-data-evaluate-expression"):
        evaluations += 1
        reply += ',value="0"'
        if scenario == "cancel-condition" and evaluations == 2:
            held = reply
            send("waiting for input release")
            continue
    elif command in ("-exec-step-instruction", "-exec-finish"):
        steps += 1
        pc += 1
        send(token + "^running")
        send('*running,thread-id="all"')
        if command == "-exec-finish" and steps == 1:
            stopped('reason="function-finished"')
        elif command == "-exec-finish" and steps == 2:
            stopped(scenario)
        elif steps > 2:
            stopped('reason="exited-normally"')
        else:
            stopped('reason="end-stepping-range"')
        continue
    elif command == "-gdb-exit":
        break
    send(reply)
