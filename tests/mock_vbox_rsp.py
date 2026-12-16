"""Reproduce the VirtualBox r150532 RSP behavior observed in the supplied GDB log.
Usage: python mock_vbox_rsp.py /path/to/GdbProbe[.exe] [x86]
This is a synthetic loopback test, not a VirtualBox emulator.
"""
import socket
import subprocess
import sys
import threading


def packet(payload):
    return b"$" + payload + b"#" + ("%02x" % (sum(payload) & 0xff)).encode("ascii")


def receive_command(conn):
    while True:
        ch = conn.recv(1)
        if not ch:
            raise EOFError
        if ch in (b"+", b"-", b"\r", b"\n"):
            continue
        if ch != b"$":
            continue
        payload = bytearray()
        while True:
            ch = conn.recv(1)
            if not ch:
                raise EOFError
            if ch == b"#":
                break
            payload.extend(ch)
        checksum = conn.recv(2)
        if len(checksum) != 2 or int(checksum, 16) != (sum(payload) & 0xff):
            raise ValueError("bad request checksum")
        return bytes(payload)


def little_hex(value, size=4):
    return b"".join(bytes(((value >> (8 * i)) & 0xff,)).hex().encode("ascii") for i in range(size))


def make_target_xml():
    core = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
            "eip", "eflags", "cs", "ss", "ds", "es", "fs", "gs"]
    fpu = ["st%d" % i for i in range(8)]
    fpu += ["fctrl", "fstat", "ftag", "fop", "fioff", "fiseg", "fooff", "foseg"]
    text = '<target version="1.0"><architecture>i386</architecture><feature name="org.gnu.gdb.i386.core">'
    text += "".join('<reg name="%s" bitsize="32" regnum="%d"/>' % (name, i)
                    for i, name in enumerate(core))
    text += "".join('<reg name="%s" bitsize="80" regnum="%d"/>' % (name, i + 16)
                    for i, name in enumerate(fpu[:8]))
    text += "".join('<reg name="%s" bitsize="32" regnum="%d"/>' % (name, i + 24)
                    for i, name in enumerate(fpu[8:]))
    text += "</feature></target>"
    return text.encode("ascii")


def run_server(listener, errors):
    target_xml = make_target_xml()
    # The bulk g reply has the first 12 i386 registers, through SS, then NUL padding.
    core_values = [0x11111111, 0x22222222, 0x33333333, 0x44444444,
                   0x55555555, 0x66666666, 0x77777777, 0x80808080,
                   0x80401234, 0x202, 0x8, 0x10]
    bulk_registers = b"".join(little_hex(v) for v in core_values) + b"\0"
    segment_registers = {12: 0x23, 13: 0x23, 14: 0x30, 15: 0x3b}

    try:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(10)
            # Match the unsolicited stop notification that arrives before qSupported's ACK.
            conn.sendall(packet(b"T05thread:01;"))
            while True:
                command = receive_command(conn)
                if command.startswith(b"qSupported"):
                    reply = b"qXfer:features:read+;PacketSize=4000"
                elif command == b"?":
                    reply = b"T05thread:01;"
                elif command.startswith(b"qXfer:features:read:target.xml:"):
                    offset_text, length_text = command.rsplit(b":", 1)[1].split(b",", 1)
                    offset = int(offset_text, 16)
                    length = int(length_text, 16)
                    chunk = target_xml[offset:offset + length]
                    marker = b"m" if offset + len(chunk) < len(target_xml) else b"l"
                    reply = marker + chunk
                elif command == b"g":
                    reply = bulk_registers
                elif command.startswith(b"p"):
                    number = int(command[1:], 16)
                    reply = little_hex(segment_registers[number]) + b"\0"
                elif command.startswith(b"m"):
                    address_text, length_text = command[1:].split(b",", 1)
                    address = int(address_text, 16)
                    length = int(length_text, 16)
                    reply = bytes((address + i) & 0xff for i in range(length)).hex().encode("ascii") + b"\0"
                else:
                    reply = b""
                conn.sendall(b"+" + packet(reply))
    except EOFError:
        pass
    except Exception as exc:
        errors.append(repr(exc))


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    architecture = sys.argv[2] if len(sys.argv) == 3 else "x86"
    if architecture != "x86":
        raise SystemExit("This mock models the observed x86 VirtualBox target only.")
    errors = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        thread = threading.Thread(target=run_server, args=(listener, errors), daemon=True)
        thread.start()
        result = subprocess.run(
            [sys.argv[1], str(listener.getsockname()[1]), architecture],
            capture_output=True, text=True, timeout=20)
        thread.join(2)
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    if errors or result.returncode != 0 or "eip = 0x80401234" not in result.stdout or "ds = 0x23" not in result.stdout or "PASS: read-only GDB probe" not in result.stdout:
        raise SystemExit("FAIL: synthetic VirtualBox RSP integration: %r" % (errors,))
    print("PASS: synthetic VirtualBox r150532 RSP integration")
