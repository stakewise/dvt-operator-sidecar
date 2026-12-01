import os
from pathlib import Path
from time import time
from unittest import mock

import jwt
import pytest
from aiohttp import ClientResponseError, RequestInfo
from multidict import CIMultiDict, CIMultiDictProxy
from yarl import URL

from src.config import settings
from src.config.settings import OBOL, SSV, validate_settings
from src.startup_checks import _check_relayer_auth
from src.validators.auth import (
    JWT_ALGORITHM,
    RelayerAuth,
    get_jwt_secret_file,
    load_jwt_secret,
)
from src.validators.tasks import get_share_indexes


def _response_error(status: int) -> ClientResponseError:
    request_info = RequestInfo(
        URL('http://relayer/validators'), 'GET', CIMultiDictProxy(CIMultiDict())
    )
    return ClientResponseError(request_info, (), status=status)


class TestRelayerAuth:
    def test_get_headers(self) -> None:
        secret = os.urandom(32)
        auth = RelayerAuth(share_index=263, jwt_secret=secret)

        headers = auth.get_headers()

        scheme, token = headers['Authorization'].split(' ')
        assert scheme == 'Bearer'
        claims = jwt.decode(token, secret, algorithms=[JWT_ALGORITHM])
        assert claims['share_index'] == 263
        assert abs(claims['iat'] - time()) <= 1

    def test_get_headers_creates_new_token(self) -> None:
        auth = RelayerAuth(share_index=1, jwt_secret=os.urandom(32))

        with mock.patch('src.validators.auth.time', return_value=1000):
            first = auth.get_headers()
        with mock.patch('src.validators.auth.time', return_value=1100):
            second = auth.get_headers()

        assert first != second

    def test_load(self, tmp_path: Path) -> None:
        secret = os.urandom(32)
        (tmp_path / 'sidecar-2.hex').write_text(secret.hex())

        with (
            mock.patch.object(settings, 'relayer_jwt_secret_file', ''),
            mock.patch.object(
                settings,
                'relayer_jwt_secret_file_template',
                str(tmp_path / 'sidecar-{share_index}.hex'),
            ),
        ):
            auth = RelayerAuth.load(2)

        assert auth == RelayerAuth(share_index=2, jwt_secret=secret)


class TestGetJwtSecretFile:
    def test_file(self) -> None:
        with (
            mock.patch.object(settings, 'relayer_jwt_secret_file', 'jwt.hex'),
            mock.patch.object(settings, 'relayer_jwt_secret_file_template', ''),
        ):
            assert get_jwt_secret_file(1) == 'jwt.hex'

    def test_template_has_priority(self) -> None:
        with (
            mock.patch.object(settings, 'relayer_jwt_secret_file', 'jwt.hex'),
            mock.patch.object(
                settings, 'relayer_jwt_secret_file_template', 'jwt/sidecar-{share_index}.hex'
            ),
        ):
            assert get_jwt_secret_file(123) == 'jwt/sidecar-123.hex'


class TestLoadJwtSecret:
    @pytest.mark.parametrize('prefix', ['', '0x'])
    def test_load(self, tmp_path: Path, prefix: str) -> None:
        secret = os.urandom(32)
        secret_file = tmp_path / 'jwt.hex'
        secret_file.write_text(f'{prefix}{secret.hex()}\n')

        assert load_jwt_secret(str(secret_file)) == secret

    def test_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="Can't open Relayer JWT secret file"):
            load_jwt_secret(str(tmp_path / 'missing.hex'))

    def test_not_hex(self, tmp_path: Path) -> None:
        secret_file = tmp_path / 'jwt.hex'
        secret_file.write_text('not-a-hex-string')

        with pytest.raises(ValueError, match='must be a hex string'):
            load_jwt_secret(str(secret_file))

    def test_too_short(self, tmp_path: Path) -> None:
        secret_file = tmp_path / 'jwt.hex'
        secret_file.write_text(os.urandom(16).hex())

        with pytest.raises(ValueError, match='at least 32 bytes'):
            load_jwt_secret(str(secret_file))


class TestGetShareIndexes:
    def test_obol(self) -> None:
        with (
            mock.patch.object(settings, 'cluster_type', OBOL),
            mock.patch.object(settings, 'obol_node_indexes', [0, 1, 2]),
        ):
            assert get_share_indexes() == [1, 2, 3]

    def test_ssv_single(self) -> None:
        with (
            mock.patch.object(settings, 'cluster_type', SSV),
            mock.patch.object(settings, 'ssv_operator_id', 123),
            mock.patch.object(settings, 'ssv_operator_ids', [456, 789]),
        ):
            assert get_share_indexes() == [123]

    def test_ssv_multiple(self) -> None:
        with (
            mock.patch.object(settings, 'cluster_type', SSV),
            mock.patch.object(settings, 'ssv_operator_id', None),
            mock.patch.object(settings, 'ssv_operator_ids', [456, 789]),
        ):
            assert get_share_indexes() == [456, 789]


class TestValidateSettings:
    def test_missing_secret(self) -> None:
        with (
            mock.patch.object(settings, 'relayer_jwt_secret_file', ''),
            mock.patch.object(settings, 'relayer_jwt_secret_file_template', ''),
        ):
            with pytest.raises(RuntimeError, match='RELAYER_JWT_SECRET_FILE'):
                validate_settings()

    def test_multiple_operators_without_template(self) -> None:
        with (
            mock.patch.object(settings, 'relayer_jwt_secret_file', 'jwt.hex'),
            mock.patch.object(settings, 'relayer_jwt_secret_file_template', ''),
            mock.patch.object(settings, 'cluster_type', OBOL),
            mock.patch.object(settings, 'obol_node_indexes', [0, 1]),
        ):
            with pytest.raises(RuntimeError, match='RELAYER_JWT_SECRET_FILE_TEMPLATE must be set'):
                validate_settings()


class TestCheckRelayerAuth:
    @pytest.fixture(autouse=True)
    def _setup(self) -> None:  # type: ignore[misc]
        auth = RelayerAuth(share_index=1, jwt_secret=os.urandom(32))
        with (
            mock.patch('src.startup_checks.get_share_indexes', return_value=[1]),
            mock.patch('src.startup_checks.RelayerAuth.load', return_value=auth),
        ):
            yield

    async def test_ok(self) -> None:
        with mock.patch(
            'src.startup_checks.relayer.get_validators', new_callable=mock.AsyncMock
        ) as get_validators:
            await _check_relayer_auth()
        get_validators.assert_awaited_once()

    async def test_unauthorized(self) -> None:
        with mock.patch(
            'src.startup_checks.relayer.get_validators',
            new_callable=mock.AsyncMock,
            side_effect=_response_error(401),
        ):
            with pytest.raises(RuntimeError, match='Relayer rejected JWT token for share_index 1'):
                await _check_relayer_auth()

    @pytest.mark.parametrize('error', [_response_error(500), TimeoutError()])
    async def test_other_errors_do_not_block_startup(self, error: Exception) -> None:
        with mock.patch(
            'src.startup_checks.relayer.get_validators',
            new_callable=mock.AsyncMock,
            side_effect=error,
        ):
            await _check_relayer_auth()
