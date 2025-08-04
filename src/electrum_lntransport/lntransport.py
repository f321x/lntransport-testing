# Copyright (C) 2018 Adam Gibson (waxwing)
# Copyright (C) 2018 The Electrum developers
# Distributed under the MIT software license, see the accompanying
# file LICENCE or http://www.opensource.org/licenses/mit-license.php

# Derived from https://gist.github.com/AdamISZ/046d05c156aaeb56cc897f85eecb3eb8

import hashlib
import asyncio
import ssl
from string import whitespace
import time
from asyncio import Queue, sleep
from functools import cached_property, partial
from typing import Optional, Tuple, Callable, Awaitable, AsyncGenerator
from typing import Union
from logging import getLogger

from aiorpcx.session import SessionKind, SessionBase
from aiorpcx.framing import FramerBase
from aiorpcx.rawsocket import RSTransport, ConnectionLostError

import electrum_ecc as ecc

from .crypto import (sha256, hmac_oneshot, get_ecdh, privkey_to_pubkey,
                     create_ephemeral_key, aead_encrypt, aead_decrypt)
from .util import log_exceptions, LNPeerAddr, ESocksProxy
from .constants import MSG_SIZE_LEN, NOISE_PROTOCOL_NAME, BOLT8_HANDSHAKE_VERSION


_logger = getLogger(__name__)


BOLT8_HANDSHAKE_TIMEOUT = 20


class QueueFramer(FramerBase):

    def __init__(self):
        self.queue = Queue()  # type: asyncio.Queue[Union[bytes, Exception]]
        self.failed = False

    def frame(self, message: bytes) -> bytes:
        return message

    def received_bytes(self, data: bytes) -> None:
        # data = decrypted, serialized lightning message
        if not self.failed:
            self.queue.put_nowait(data)

    async def receive_message(self) -> bytes:
        msg = await self.queue.get()
        if isinstance(msg, Exception):
            raise msg
        return msg

    def fail(self, exception) -> None:
        # fail puts the ConnectionLostError on the queue
        # if asyncio calls connection_lost in RSTransport
        self.failed = True
        self.queue.put_nowait(exception)


class LightningPeerConnectionClosed(Exception): pass
class HandshakeFailed(Exception): pass


class HandshakeState:
    protocol_name: bytes = NOISE_PROTOCOL_NAME
    handshake_version: bytes = BOLT8_HANDSHAKE_VERSION

    def __init__(self, prologue: bytes, responder_pub: bytes):
        self.prologue = prologue
        self.responder_pub = responder_pub
        self.h = sha256(self.protocol_name)  # type: bytes
        self.ck = self.h  # type: bytes
        self.update(self.prologue)
        self.update(self.responder_pub)

    def update(self, data: bytes) -> bytes:
        self.h = sha256(self.h + data)
        return self.h


def get_bolt8_hkdf(salt: bytes, ikm: bytes) -> Tuple[bytes, bytes]:
    """RFC5869 HKDF instantiated in the specific form
    used in Lightning BOLT 8:
    Extract and expand to 64 bytes using HMAC-SHA256,
    with info field set to a zero length string as per BOLT8
    Return as two 32 byte fields.
    """
    # Extract
    prk: bytes = hmac_oneshot(salt, msg=ikm, digest=hashlib.sha256)
    assert len(prk) == 32
    # Expand
    info = b""
    T0 = b""
    T1 = hmac_oneshot(prk, T0 + info + b"\x01", digest=hashlib.sha256)
    T2 = hmac_oneshot(prk, T1 + info + b"\x02", digest=hashlib.sha256)
    assert len(T1 + T2) == 64
    return T1, T2


def act1_initiator_message(hs: HandshakeState, epriv: bytes, epub: bytes) -> Tuple[bytes, bytes]:
    ss = get_ecdh(epriv, hs.responder_pub)
    ck2, temp_k1 = get_bolt8_hkdf(hs.ck, ss)
    hs.ck = ck2
    c = aead_encrypt(temp_k1, 0, hs.update(epub), b"")
    # for next step if we do it
    hs.update(c)
    msg = hs.handshake_version + epub + c
    assert len(msg) == 50
    return msg, temp_k1


class BOLT8Protocol(RSTransport):
    _privkey: bytes
    _remote_pubkey: bytes

    def __init__(
        self,
        prologue: bytes,
        session_factory: Callable[[any], SessionBase],
        privkey: bytes,
        peer_pubkey: Optional[bytes] = None,
        whitelist=None
    ):
        framer = QueueFramer()
        kind = SessionKind.SERVER if peer_pubkey is None else SessionKind.CLIENT
        self._remote_pubkey = peer_pubkey if peer_pubkey else None
        self.prologue = prologue
        self.msg_size_len = MSG_SIZE_LEN[prologue]  # type: int
        self.whitelist = whitelist

        RSTransport.__init__(self, session_factory, framer, kind)
        assert type(privkey) is bytes and len(privkey) == 32
        self._privkey = privkey
        self._data = bytearray()
        self._data_received = asyncio.Event()
        self.handshake_done = asyncio.Event()
        self._decrypt_messages_task = None  # type: Optional[asyncio.Task]

    @property
    def is_listener(self) -> bool:
        return self.kind == SessionKind.SERVER

    async def write(self, message: bytes) -> None:
        encrypted_msg = self._encrypt_message(message)
        await super().write(encrypted_msg)

    def connection_made(self, transport):
        self._decrypt_messages_task = self.loop.create_task(self._decrypt_messages())
        if self.remote_pubkey is None:
            # defer session creation for incoming connections until pubkey is available
            # as the LNSession depends on the pubkey being available.
            self._asyncio_transport = transport
            self.loop.create_task(self.defer_connection_made_after_handshake(transport))
        else:
            RSTransport.connection_made(self, transport)

    async def defer_connection_made_after_handshake(self, transport):
        try:
            await asyncio.wait_for(self.handshake_done.wait(), timeout=BOLT8_HANDSHAKE_TIMEOUT)
        except TimeoutError:
            # RSTransport.connection_made will never be called, however this should be fine
            await self.abort()
            return
        assert self.remote_pubkey and len(self.remote_pubkey) == 33, self.remote_pubkey
        RSTransport.connection_made(self, transport)

    def connection_lost(self, exc):
        RSTransport.connection_lost(self, exc)
        if self._decrypt_messages_task is not None:
            self._decrypt_messages_task.cancel()
            self._decrypt_messages_task = None
        if self._process_messages_task is not None:  # fixme: this should be done in parent class
            self._process_messages_task.cancel()
            self._process_messages_task = None

    def data_received(self, chunk: bytes) -> None:
        """Called by asyncio when a message comes in."""
        if self.session:
            self.session.data_received(chunk)
        self._data += chunk
        self._data_received.set()
        # _decrypt_messages will decrypt chunk and put it on QueueFramer

    def _encrypt_message(self, msg: bytes) -> bytes:
        l = len(msg).to_bytes(self.msg_size_len, 'big')
        lc = aead_encrypt(self.sk, self.sn(), b'', l)
        c = aead_encrypt(self.sk, self.sn(), b'', msg)
        assert len(lc) == 16 + self.msg_size_len
        assert len(c) == len(msg) + 16
        return lc+c

    @log_exceptions
    async def _read_handshake_data(self, length: int) -> bytes:
        await self._data_received.wait()
        chunk = self._data[:length]
        del self._data[:length]
        if not self._data:
            self._data_received.clear()
        return chunk

    @log_exceptions
    async def _decrypt_messages(self):
        if self.is_listener:
            await self.listener_handshake()
        else:
            await self.handshake()
        header_length = 16 + self.msg_size_len
        while True:
            rn_l, rk_l = self.rn()
            rn_m, rk_m = self.rn()
            while True:
                if len(self._data) >= header_length:
                    lc = bytes(self._data[:header_length])
                    l = aead_decrypt(rk_l, rn_l, b'', lc)
                    length = int.from_bytes(l, 'big')
                    offset = header_length + length + 16
                    if len(self._data) >= offset:
                        c = bytes(self._data[header_length:offset])
                        del self._data[:offset]  # much faster than: buffer=buffer[offset:]
                        msg = aead_decrypt(rk_m, rn_m, b'', c)
                        self._framer.received_bytes(msg)
                        break
                await self._data_received.wait()
                self._data_received.clear()

    async def listener_handshake(self, *, epriv: bytes = None):
        hs = HandshakeState(self.prologue, privkey_to_pubkey(self._privkey))
        act1 = b''
        while len(act1) < 50:
            buf = await self._read_handshake_data(50 - len(act1))
            if not buf:
                raise HandshakeFailed('responder disconnected')
            act1 += buf
        if len(act1) != 50:
            raise HandshakeFailed('responder: short act 1 read, length is ' + str(len(act1)))
        if bytes([act1[0]]) != HandshakeState.handshake_version:
            raise HandshakeFailed('responder: bad handshake version in act 1')
        c = act1[-16:]
        re = act1[1:34]
        h = hs.update(re)
        ss = get_ecdh(self._privkey, re)
        ck, temp_k1 = get_bolt8_hkdf(sha256(HandshakeState.protocol_name), ss)
        _p = aead_decrypt(temp_k1, 0, h, c)
        hs.update(c)
        # act 2
        if epriv is None:
            epriv, epub = create_ephemeral_key()
        else:
            epub = ecc.ECPrivkey(epriv).get_public_key_bytes()
        hs.ck = ck
        hs.responder_pub = re
        msg, temp_k2 = act1_initiator_message(hs, epriv, epub)
        await super().write(msg)
        # act 3
        act3 = b''
        while len(act3) < 66:
            buf = await self._read_handshake_data(66 - len(act3))
            if not buf:
                raise HandshakeFailed('responder disconnected')
            act3 += buf
        if len(act3) != 66:
            raise HandshakeFailed('responder: short act 3 read, length is ' + str(len(act3)))
        if bytes([act3[0]]) != HandshakeState.handshake_version:
            raise HandshakeFailed('responder: bad handshake version in act 3')
        c = act3[1:50]
        t = act3[-16:]
        rs = aead_decrypt(temp_k2, 1, hs.h, c)
        ss = get_ecdh(epriv, rs)
        ck, temp_k3 = get_bolt8_hkdf(hs.ck, ss)
        _p = aead_decrypt(temp_k3, 0, hs.update(c), t)
        self.rk, self.sk = get_bolt8_hkdf(ck, b'')
        self.init_counters(ck)
        self._remote_pubkey = rs
        if self.whitelist is not None and rs not in self.whitelist:
            raise HandshakeFailed(f'Not authorised {rs.hex()}')
        self.handshake_done.set()
        return rs

    async def handshake(self) -> None:
        assert self._remote_pubkey is not None
        hs = HandshakeState(self.prologue, self._remote_pubkey)
        # Get a new ephemeral key
        epriv, epub = create_ephemeral_key()
        msg, _temp_k1 = act1_initiator_message(hs, epriv, epub)
        # act 1
        await super().write(msg)
        rspns = await self._read_handshake_data(2**10)
        if len(rspns) != 50:
            raise HandshakeFailed(
                f"Lightning handshake act 1 response has bad length, "
                f"are you sure this is the right pubkey? {self._remote_pubkey.hex()}"
            )
        hver, alice_epub, tag = rspns[0], rspns[1:34], rspns[34:]
        if bytes([hver]) != hs.handshake_version:
            raise HandshakeFailed("unexpected handshake version: {}".format(hver))
        # act 2
        hs.update(alice_epub)
        ss = get_ecdh(epriv, alice_epub)
        ck, temp_k2 = get_bolt8_hkdf(hs.ck, ss)
        hs.ck = ck
        p = aead_decrypt(temp_k2, 0, hs.h, tag)
        hs.update(tag)
        # act 3
        my_pubkey = privkey_to_pubkey(self._privkey)
        c = aead_encrypt(temp_k2, 1, hs.h, my_pubkey)
        hs.update(c)
        ss = get_ecdh(self._privkey[:32], alice_epub)
        ck, temp_k3 = get_bolt8_hkdf(hs.ck, ss)
        hs.ck = ck
        t = aead_encrypt(temp_k3, 0, hs.h, b'')
        msg = hs.handshake_version + c + t
        await super().write(msg)
        self.sk, self.rk = get_bolt8_hkdf(hs.ck, b'')
        self.init_counters(ck)
        self.handshake_done.set()

    def rn(self):
        o = self._rn, self.rk
        self._rn += 1
        if self._rn == 1000:
            self.r_ck, self.rk = get_bolt8_hkdf(self.r_ck, self.rk)
            self._rn = 0
        return o

    def sn(self):
        o = self._sn
        self._sn += 1
        if self._sn == 1000:
            self.s_ck, self.sk = get_bolt8_hkdf(self.s_ck, self.sk)
            self._sn = 0
        return o

    def init_counters(self, ck):
        self._sn = 0
        self._rn = 0
        self.r_ck = ck
        self.s_ck = ck

    @property
    def remote_pubkey(self) -> Optional[bytes]:
        return self._remote_pubkey


class LNSession(SessionBase):
    MSG_PROCESSING_TIMEOUT = 60  # after how long the msg handler should be aborted

    def __init__(self, protocol: BOLT8Protocol):
        # TODO: adapt cost constants to lightning protocol use case
        super().__init__(protocol)
        self.cost_hard_limit = 10000
        assert protocol.remote_pubkey is not None
        self._outgoing_msg_queue = asyncio.Queue()  # type: asyncio.Queue[bytes]

    def send_serialized_message(self, serialized_msg: bytes) -> asyncio.Event:
        """The returned event can be awaited to know that a message has been written to
        the socket"""
        if self.is_closing():
            raise ConnectionLostError("cannot send message, connection closed")
        message_sent = asyncio.Event()
        self._outgoing_msg_queue.put_nowait((serialized_msg, message_sent))
        return message_sent

    async def _process_messages_loop(self, recv_message: Callable[[], Awaitable[bytes]]):
        """Spawned in SessionBase once connection is established"""
        await self._group.spawn(self._write_outgoing_messages())
        while True:
            try:
                message = await recv_message()
                # do not handle new messages if transport is already closing
                if message and not self.transport.is_closing():
                    await asyncio.wait_for(self.process_message(message), timeout=self.MSG_PROCESSING_TIMEOUT)
            except ConnectionLostError:
                # kills the taskgroup so the write task gets stopped too.
                raise
            except Exception as e:
                self._bump_errors(e)
                self.logger.error(f"exception when processing message: {str(e)}")
                # this will cause recv_message to raise ConnectionLostError, stopping this task
                await self._group.spawn(self.close())
                await asyncio.sleep(1)

    def data_received(self, data):
        # this gets called in BOLT8Protocol when we receive data
        # and will bump the cost in SessionBase. If the peer tries to
        # spam us we can abort the connection preventing the peer from filling our memory
        super().data_received(data)
        # TODO: the cost calculation is based on the SessionBase default constants. Assuming they
        # are reasonable for preventing ressource exhaustion but they potentially have to be adapted
        # to the lightning use-case
        if self.cost > self.cost_hard_limit and not self.is_closing():
            self.logger.warning(
                f"Peer [{self.remote_pubkey}] is spamming a lot of data: {self.recv_size} bytes. "
                f"Killing connection."
            )
            asyncio.run_coroutine_threadsafe(self.abort(), self.loop)

    async def process_message(self, message: bytes) -> None:
        raise NotImplementedError()

    async def _write_outgoing_messages(self):
        while True:
            msg, sent_event = await self._outgoing_msg_queue.get()
            await self._send_message(msg)
            sent_event.set()

    async def connection_lost(self):
        # gets called when _process_messages_loop exits
        self._outgoing_msg_queue.shutdown(immediate=True)
        await self._group.cancel_remaining()

    @property
    def remote_pubkey(self) -> Optional[bytes]:
        return self.transport.remote_pubkey

    @property
    def bolt8_handshake_done(self) -> bool:
        return self.transport.handshake_done.is_set()

    @property
    def is_listener(self):
        return self.transport.is_listener


class LNClient:

    def __init__(
        self,
        prologue: bytes,
        privkey: bytes,
        peer_addr: LNPeerAddr,
        session_factory: Callable[[any], SessionBase],
        proxy: Optional[ESocksProxy] = None,
        loop: Optional[asyncio.AbstractEventLoop] = None,
    ):
        assert type(privkey) is bytes and len(privkey) == 32
        self.privkey = privkey
        self.peer_addr = peer_addr
        self.proxy = proxy
        self.loop = loop or asyncio.get_event_loop()
        self.session_factory = session_factory
        self.protocol_factory = partial(
            BOLT8Protocol,
            prologue,
            self.session_factory,
            self.privkey,
            peer_pubkey=self.peer_addr.pubkey,
        )
        self.session = None  # type: Optional[LNSession]

    async def create_connection(self) -> Tuple[asyncio.Transport, BOLT8Protocol]:
        connector = self.proxy or self.loop
        return await connector.create_connection(
            protocol_factory=self.protocol_factory,
            host=self.peer_addr.host,
            port=self.peer_addr.port,
        )

    async def __aenter__(self) -> SessionBase:
        try:
            _transport, protocol = await self.create_connection()
            await asyncio.wait_for(protocol.handshake_done.wait(), timeout=BOLT8_HANDSHAKE_TIMEOUT)
        except Exception as e:
            raise ConnectionLostError(f"{repr(e)}")
        self.session = protocol.session
        assert isinstance(self.session, SessionBase), type(self.session)
        return self.session

    async def __aexit__(self, exc_type, exc_value, traceback):
        if not self.session.is_closing():
            await self.session.close()


class LNServer:

    def __init__(
        self,
        prologue: bytes,
        privkey: bytes,
        session_factory: Callable[[any], LNSession],
        whitelist: Optional[set[bytes]] = None,
        host: Optional[str] = None,
        port: Optional[int] = None,
        *,
        loop=None,
    ):
        assert type(privkey) is bytes and len(privkey) == 32
        self.privkey = privkey
        self.host = host
        self.port = port
        self.whitelist = whitelist
        self.loop = loop or asyncio.get_event_loop()
        self.protocol_factory = partial(
            BOLT8Protocol,
            prologue,
            session_factory,
            privkey,
            whitelist=whitelist
        )
        self.server = None  # type: Optional[asyncio.Server]

    async def __aenter__(self) -> asyncio.Server:
        server = await self.loop.create_server(
            protocol_factory=self.protocol_factory,
            host=self.host,
            port=self.port,
        )
        self.server = server
        return server

    async def __aexit__(self, exc_type, exc_value, traceback):
        if self.server is not None:
            # Server.close() only stops accepting new incoming connections
            if self.server.is_serving():
                self.server.close()
            self.server.close_clients()
            try:
                await asyncio.wait_for(self.server.wait_closed(), timeout=10)
            except TimeoutError:
                self.server.abort_clients()
            self.server = None


async def create_bolt8_server(
    prologue: bytes,
    privkey: bytes,
    session_factory: Callable[[any], SessionBase],
    whitelist: Optional[set[bytes]] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
    *,
    loop=None,
    ssl=None,
) -> asyncio.Server:
    assert ssl is None, "Not using ssl with bolt8"
    loop = loop or asyncio.get_event_loop()
    protocol_factory = partial(
        BOLT8Protocol,
        prologue,
        session_factory,
        privkey,
        whitelist=whitelist
    )
    return await loop.create_server(protocol_factory, host=host, port=port)
