import os
from collections.abc import AsyncIterator
from unittest import mock

import jwt
import pytest
from aiohttp import ClientResponseError, ClientSession, web
from aiohttp.test_utils import TestServer

from src.config import settings
from src.validators import relayer
from src.validators.auth import JWT_ALGORITHM, RelayerAuth
from src.validators.typings import PushSignaturesRequestItem


class RelayerStub:
    """Local HTTP server, records requests and returns configured status."""

    def __init__(self) -> None:
        self.status = 200
        self.requests: list[tuple[str, dict, dict | None]] = []

    async def handle_validators(self, request: web.Request) -> web.Response:
        self.requests.append(('/validators', dict(request.headers), None))
        return web.json_response({'validators': []}, status=self.status)

    async def handle_signatures(self, request: web.Request) -> web.Response:
        self.requests.append(('/signatures', dict(request.headers), await request.json()))
        return web.json_response({}, status=self.status)


@pytest.fixture()
async def relayer_stub() -> AsyncIterator[RelayerStub]:
    stub = RelayerStub()
    app = web.Application()
    app.router.add_get('/validators', stub.handle_validators)
    app.router.add_post('/signatures', stub.handle_signatures)

    async with TestServer(app) as server:
        with mock.patch.object(settings, 'relayer_endpoint', str(server.make_url(''))):
            yield stub


@pytest.fixture()
def auth() -> RelayerAuth:
    return RelayerAuth(share_index=263, jwt_secret=os.urandom(32))


def _decode_auth_header(headers: dict, auth: RelayerAuth) -> dict:
    scheme, token = headers['Authorization'].split(' ')
    assert scheme == 'Bearer'
    return jwt.decode(token, auth.jwt_secret, algorithms=[JWT_ALGORITHM])


async def test_get_validators_sends_token(relayer_stub: RelayerStub, auth: RelayerAuth) -> None:
    async with ClientSession() as session:
        assert await relayer.get_validators(session, auth) == []

    [(_, headers, _)] = relayer_stub.requests
    assert _decode_auth_header(headers, auth)['share_index'] == 263


async def test_push_signatures_sends_token(relayer_stub: RelayerStub, auth: RelayerAuth) -> None:
    item = PushSignaturesRequestItem(
        public_key='0x01',
        public_key_shares=[],
        exit_signature='0x02',
        deposit_signature='0x03',
    )
    async with ClientSession() as session:
        await relayer.push_signatures(session, {item.public_key: item}, auth)

    [(_, headers, body)] = relayer_stub.requests
    assert _decode_auth_header(headers, auth)['share_index'] == 263
    assert body is not None
    assert body['share_index'] == 263


async def test_unauthorized(relayer_stub: RelayerStub, auth: RelayerAuth) -> None:
    relayer_stub.status = 401

    async with ClientSession() as session:
        with mock.patch.object(relayer.logger, 'error') as logger_error:
            with pytest.raises(ClientResponseError):
                await relayer.get_validators(session, auth)

    logger_error.assert_called_once()
    assert 'Relayer rejected JWT token' in logger_error.call_args.args[0]
