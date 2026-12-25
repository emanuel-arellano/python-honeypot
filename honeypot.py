"""A small honeypot: fake Telnet, FTP and web logins that record who tries to get in.

Nothing here is real. No login ever succeeds and nothing a visitor sends is ever run.

    python honeypot.py            only this computer can connect (safe for testing)
    python honeypot.py --public   anyone can connect (cloud server only)
"""
import argparse
import asyncio
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import parse_qs

# Safety limits, so a visitor can't exhaust the server
SESSION_SECONDS = 60      # hang up after this long
MAX_LINE = 1024           # most bytes read for one line of input
MAX_BODY = 4096           # most bytes read from a web form
MAX_VISITORS = 100        # connections open at once
MAX_PER_IP = 5            # connections open at once from one address
MAX_ROWS = 500_000        # stop saving after this many events

open_by_ip = Counter()


# ---------- 1. Storage ----------

def open_database(path):
    db = sqlite3.connect(path)
    db.execute("""CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY, time_utc TEXT, service TEXT, ip TEXT,
        event TEXT, username TEXT, password TEXT, detail TEXT)""")
    db.commit()
    return db


def save(db, service, ip, event, username="", password="", detail=""):
    """Save one event. The ? marks keep attacker text as data, never as SQL."""
    rows = db.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
    if rows >= MAX_ROWS:
        return
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    db.execute(
        "INSERT INTO events (time_utc, service, ip, event, username, password, detail)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (now, service, ip, event, username[:200], password[:200], detail[:500]))
    db.commit()
    # repr() stops hidden control characters from messing with your terminal
    print(f"{now}  {service:<6} {ip:<15} {event:<8} {username[:40]!r} {password[:40]!r}")


# ---------- 2. Reading input safely ----------

def clean(raw):
    """Turn raw bytes into text, dropping Telnet control codes and odd characters."""
    out, i = bytearray(), 0
    while i < len(raw):
        if raw[i] == 255:                       # 255 starts a Telnet control code
            i += 3 if i + 1 < len(raw) and raw[i + 1] >= 251 else 2
        else:
            out.append(raw[i])
            i += 1
    text = out.decode("utf-8", errors="replace")
    return "".join(c for c in text if c.isprintable()).strip()


async def read_line(reader):
    raw = await reader.readline()
    if not raw:
        raise ConnectionError("visitor hung up")
    return clean(raw)


async def send(writer, text):
    writer.write(text.encode())
    await writer.drain()


# ---------- 3. The fake services ----------

async def fake_telnet(reader, writer, db, ip):
    await send(writer, "\r\nUbuntu 22.04.4 LTS\r\n")
    for _ in range(3):
        await send(writer, "login: ")
        username = await read_line(reader)
        await send(writer, "Password: ")
        password = await read_line(reader)
        save(db, "telnet", ip, "login", username, password)
        await asyncio.sleep(1)                  # real servers pause too
        await send(writer, "\r\nLogin incorrect\r\n")


async def fake_ftp(reader, writer, db, ip):
    await send(writer, "220 FTP server ready\r\n")
    username = ""
    for _ in range(10):
        command, _, value = (await read_line(reader)).partition(" ")
        command = command.upper()
        if command == "USER":
            username = value
            await send(writer, "331 Password required\r\n")
        elif command == "PASS":
            save(db, "ftp", ip, "login", username, value)
            await send(writer, "530 Login incorrect\r\n")
        elif command == "QUIT":
            await send(writer, "221 Goodbye\r\n")
            return
        else:
            save(db, "ftp", ip, "command", detail=f"{command} {value}")
            await send(writer, "530 Please login with USER and PASS\r\n")


LOGIN_PAGE = """<!doctype html><title>Admin Login</title><h1>Admin Login</h1>
<form method="post" action="/login"><input name="username" placeholder="Username">
<input name="password" type="password" placeholder="Password"><button>Sign in</button></form>"""


async def fake_web(reader, writer, db, ip):
    request = await read_line(reader)           # for example: GET /admin HTTP/1.1
    method, _, rest = request.partition(" ")
    path = rest.rsplit(" ", 1)[0]
    headers = {}
    for _ in range(50):
        line = await read_line(reader)
        if not line:                            # a blank line ends the headers
            break
        name, _, value = line.partition(":")
        headers[name.lower()] = value.strip()

    detail = f"{method} {path} | {headers.get('user-agent', '')}"
    status = "200 OK"
    length = headers.get("content-length", "0")
    size = min(int(length), MAX_BODY) if length.isascii() and length.isdigit() and len(length) < 10 else 0
    if method == "POST" and size:
        form = parse_qs((await reader.readexactly(size)).decode("utf-8", "replace"))
        username = clean(form.get("username", [""])[0].encode())
        password = clean(form.get("password", [""])[0].encode())
        save(db, "web", ip, "login" if username or password else "request",
             username, password, detail)
        status = "401 Unauthorized"
    else:
        save(db, "web", ip, "request", detail=detail)
    await send(writer, f"HTTP/1.1 {status}\r\nContent-Type: text/html\r\n"
                       f"Content-Length: {len(LOGIN_PAGE)}\r\nConnection: close\r\n\r\n{LOGIN_PAGE}")


# ---------- 4. Handling each visitor ----------

def make_handler(name, service, db):
    async def handle(reader, writer):
        peer = writer.get_extra_info("peername")
        ip = peer[0] if peer else "unknown"
        if open_by_ip.total() >= MAX_VISITORS or open_by_ip[ip] >= MAX_PER_IP:
            writer.close()
            return
        open_by_ip[ip] += 1
        try:
            save(db, name, ip, "connect")
            await asyncio.wait_for(service(reader, writer, db, ip), SESSION_SECONDS)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError, ValueError):
            pass                                # hung up, too slow, or sent too much
        finally:
            open_by_ip[ip] -= 1
            if not open_by_ip[ip]:
                del open_by_ip[ip]
            writer.close()
    return handle


SERVICES = {"telnet": (fake_telnet, 2323), "ftp": (fake_ftp, 2121), "web": (fake_web, 8080)}


async def start(host, db, ports=None):
    servers = []
    for name, (service, port) in SERVICES.items():
        port = ports[name] if ports else port
        servers.append(await asyncio.start_server(
            make_handler(name, service, db), host, port, limit=MAX_LINE))
        print(f"Fake {name} listening on {host}:{port}")
    return servers


async def main():
    parser = argparse.ArgumentParser(description="A small honeypot")
    parser.add_argument("--public", action="store_true",
                        help="accept connections from anyone (cloud server only)")
    parser.add_argument("--db", default="honeypot.db")
    args = parser.parse_args()
    db = open_database(args.db)
    await start("0.0.0.0" if args.public else "127.0.0.1", db)
    print("Waiting for visitors. Press Ctrl+C to stop.\n")
    await asyncio.Event().wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nStopped.")
