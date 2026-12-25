"""Pretend to be an attacker and check that the honeypot records it.

    python test_honeypot.py
"""
import asyncio
import unittest

import honeypot

PORTS = {"telnet": 42323, "ftp": 42121, "web": 48080}


class HoneypotTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.db = honeypot.open_database(":memory:")
        self.servers = await honeypot.start("127.0.0.1", self.db, PORTS)

    async def asyncTearDown(self):
        for server in self.servers:
            server.close()
        self.db.close()

    async def talk(self, service, data):
        reader, writer = await asyncio.open_connection("127.0.0.1", PORTS[service])
        writer.write(data)
        writer.write_eof()
        reply = await asyncio.wait_for(reader.read(), 10)
        writer.close()
        return reply

    def logins(self):
        return self.db.execute(
            "SELECT service, username, password FROM events WHERE event='login'").fetchall()

    async def test_telnet_login_is_recorded_and_refused(self):
        reply = await self.talk("telnet", b"\xff\xfb\x01root\r\n123456\r\n")
        self.assertIn(b"Login incorrect", reply)
        self.assertEqual(self.logins(), [("telnet", "root", "123456")])

    async def test_ftp_login_is_recorded_and_refused(self):
        reply = await self.talk("ftp", b"USER admin\r\nPASS letmein\r\nQUIT\r\n")
        self.assertIn(b"530", reply)
        self.assertEqual(self.logins(), [("ftp", "admin", "letmein")])

    async def test_web_login_is_recorded_and_refused(self):
        body = b"username=admin&password=p%40ss"
        reply = await self.talk("web", b"POST /login HTTP/1.1\r\nContent-Length: "
                                + str(len(body)).encode() + b"\r\n\r\n" + body)
        self.assertIn(b"401", reply)
        self.assertEqual(self.logins(), [("web", "admin", "p@ss")])

    async def test_sql_injection_is_stored_as_plain_text(self):
        attack = "x'); DROP TABLE events;--"
        await self.talk("ftp", f"USER {attack}\r\nPASS x\r\nQUIT\r\n".encode())
        self.assertEqual(self.logins(), [("ftp", attack, "x")])

    async def test_oversized_and_garbage_input_does_not_crash_it(self):
        for service in PORTS:
            for junk in (b"A" * 50_000, bytes(range(256)) * 4, b"\r\n", b""):
                try:
                    await self.talk(service, junk)
                except OSError:
                    pass
        await self.talk("ftp", b"USER still\r\nPASS alive\r\nQUIT\r\n")
        self.assertIn(("ftp", "still", "alive"), self.logins())

    async def test_one_address_cannot_use_every_connection(self):
        visitors = [await asyncio.open_connection("127.0.0.1", PORTS["ftp"]) for _ in range(8)]
        await asyncio.sleep(0.3)
        self.assertEqual(honeypot.open_by_ip["127.0.0.1"], honeypot.MAX_PER_IP)
        for _, writer in visitors:
            writer.close()
        await asyncio.sleep(0.3)
        self.assertEqual(honeypot.open_by_ip.total(), 0)


if __name__ == "__main__":
    unittest.main()
