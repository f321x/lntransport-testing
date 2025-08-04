import asyncio
import unittest
from asyncio import TaskGroup
from typing import List

import electrum_ecc as ecc
from electrum_lntransport import *
from aiorpcx import TaskGroup, RPCSession, MessageSession

from .util import needs_test_with_all_chacha20_implementations


class TestLNTransport(unittest.IsolatedAsyncioTestCase):
    # todo: test vectors from https://github.com/lightning/bolts/blob/master/08-transport.md#appendix-a-transport-test-vectors

    @needs_test_with_all_chacha20_implementations
    async def test_responder(self):
        # local static
        ls_priv=bytes.fromhex('2121212121212121212121212121212121212121212121212121212121212121')
        # ephemeral
        e_priv=bytes.fromhex('2222222222222222222222222222222222222222222222222222222222222222')

        protocol = BOLT8Protocol(
            prologue=b'lightning',
            session_factory=lambda t: None,
            privkey=ls_priv
        )

        handshake_data1 = bytes.fromhex(
            '00036360e856310ce5d294e8be33fc807077dc56ac80d95d9cd4ddbd21325eff73f70df6086551151f58b8afe6c195782c6a'
        )
        handshake_data2 = bytes.fromhex(
            '00b9e3a702e93e3a9948c2ed6e5fd7590a6e1c3a0344cfc9d5b57357049aa22355361aa02e55a8fc28fef5bd6d71ad0c38228dc68b1c466263b47fdf31e560e139ba'
        )

        protocol._data = bytearray(handshake_data1 + handshake_data2)
        protocol._data_received.set()

        written_data = []
        class MockWrite:
            def write(self, data):
                written_data.append(data)

        protocol.is_closing = lambda: False
        protocol._asyncio_transport = MockWrite()

        remote_static_pubkey = await protocol.listener_handshake(epriv=e_priv)
        self.assertEqual(len(written_data), 1)
        self.assertEqual(len(written_data[0]), 50)
        self.assertTrue(protocol.handshake_done.is_set())
        self.assertEqual(
            remote_static_pubkey.hex(),
    "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa",
        )

    @needs_test_with_all_chacha20_implementations
    async def test_loop(self):
        server_key = ecc.ECPrivkey.generate_random_key()
        client_key = ecc.ECPrivkey.generate_random_key()
        messages_sent_by_client = [
            b'hello from client',
            b'long data from client ' + bytes(range(256)) * 100 + b'... client done',
            b'client is running out of things to say',
        ]
        messages_sent_by_server = [
            b'hello from server',
            b'hello2 from server',
            b'long data from server ' + bytes(range(256)) * 100 + b'... server done',
        ]

        class TestSession(MessageSession):
            def __init__(self, transport, *, loop=None):
                super().__init__(transport, loop=loop)
                self.received_messages = []

            async def handle_message(self, message):
                self.received_messages.append(message)

            async def send_test_messages(self, messages):
                for msg in messages:
                    self.transport.write(msg)
                    await asyncio.sleep(0.01)

        server_sessions = []

        def server_session_factory(transport):
            session = TestSession(transport)
            server_sessions.append(session)
            return session

        def client_session_factory(transport):
            session = TestSession(transport)
            return session

        async def test(client_session, server_session):
            # test sending from client to server
            await client_session.send_test_messages(messages_sent_by_client)
            await asyncio.sleep(0.1)
            self.assertEqual(
                len(server_session.received_messages),
                len(messages_sent_by_client),
            )
            for i, expected_msg in enumerate(messages_sent_by_client):
                self.assertEqual(
                    server_session.received_messages[i],
                    expected_msg,
                )

            # test sending from server to client
            await server_session.send_test_messages(messages_sent_by_server)
            await asyncio.sleep(0.1)
            self.assertEqual(
                len(client_session.received_messages),
                len(messages_sent_by_server),
            )
            for i, expected_msg in enumerate(messages_sent_by_server):
                self.assertEqual(
                    client_session.received_messages[i],
                    expected_msg,
                )

        async def connect_and_test(port: int):
            peer_addr = LNPeerAddr(
                '127.0.0.1',
                port,
                server_key.get_public_key_bytes(),
            )
            async with LNClient(
                prologue=b'lightning',
                privkey=client_key.get_secret_bytes(),
                session_factory=client_session_factory,
                peer_addr=peer_addr,
            ) as client_session:
                await test(client_session, server_sessions[0])

        server = await create_bolt8_server(
                prologue=b'lightning',
                privkey=server_key.get_secret_bytes(),
                whitelist=None,
                session_factory=server_session_factory,
                host='127.0.0.1',
                port=None,  # will assign free random port
            )
        server_port = server.sockets[0].getsockname()[1]

        try:
            await asyncio.wait_for(connect_and_test(server_port), timeout=5)
        finally:
            server.close()
            # await asyncio.wait_for(server.wait_closed(), timeout=2)

    def test_split_host_port(self):
        self.assertEqual(split_host_port("[::1]:8000"), ("::1", "8000"))
        self.assertEqual(split_host_port("[::1]"), ("::1", "9735"))
        self.assertEqual(split_host_port("[2601:602:8800:9a:dc59:a4ff:fede:24a9]:9735"), ("2601:602:8800:9a:dc59:a4ff:fede:24a9", "9735"))
        self.assertEqual(split_host_port("[2601:602:8800::a4ff:fede:24a9]:9735"), ("2601:602:8800::a4ff:fede:24a9", "9735"))
        self.assertEqual(split_host_port("kæn.guru:8000"), ("kæn.guru", "8000"))
        self.assertEqual(split_host_port("kæn.guru"), ("kæn.guru", "9735"))
        self.assertEqual(split_host_port("127.0.0.1:8000"), ("127.0.0.1", "8000"))
        self.assertEqual(split_host_port("127.0.0.1"), ("127.0.0.1", "9735"))
        # accepted by getaddrinfo but not ipaddress.ip_address
        self.assertEqual(split_host_port("127.0.0:8000"), ("127.0.0", "8000"))
        self.assertEqual(split_host_port("127.0.0"), ("127.0.0", "9735"))
        self.assertEqual(split_host_port("electrum.org:8000"), ("electrum.org", "8000"))
        self.assertEqual(split_host_port("electrum.org"), ("electrum.org", "9735"))

        with self.assertRaises(ConnStringFormatError):
            split_host_port("electrum.org:8000:")
        with self.assertRaises(ConnStringFormatError):
            split_host_port("electrum.org:")

    def test_extract_nodeid(self):
        pubkey1 = ecc.GENERATOR.get_public_key_bytes(compressed=True)
        with self.assertRaises(ConnStringFormatError):
            extract_nodeid("00" * 32 + "@localhost")
        with self.assertRaises(ConnStringFormatError):
            extract_nodeid("00" * 33 + "@")
        # pubkey + host
        self.assertEqual(extract_nodeid("00" * 33 + "@localhost"), (b"\x00" * 33, "localhost"))
        self.assertEqual(extract_nodeid(f"{pubkey1.hex()}@11.22.33.44"), (pubkey1, "11.22.33.44"))
        self.assertEqual(extract_nodeid(f"{pubkey1.hex()}@[2001:41d0:e:734::1]"), (pubkey1, "[2001:41d0:e:734::1]"))
        # pubkey + host + port
        self.assertEqual(extract_nodeid(f"{pubkey1.hex()}@11.22.33.44:5555"), (pubkey1, "11.22.33.44:5555"))
        self.assertEqual(extract_nodeid(f"{pubkey1.hex()}@[2001:41d0:e:734::1]:8888"), (pubkey1, "[2001:41d0:e:734::1]:8888"))
        # just pubkey
        self.assertEqual(extract_nodeid(f"{pubkey1.hex()}"), (pubkey1, None))
