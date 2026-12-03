import os
from binascii import unhexlify
from dataclasses import dataclass
from time import time

import jwt

from src.config import settings

JWT_ALGORITHM = 'HS256'
JWT_SECRET_MIN_LENGTH = 32

# Claim binds the token to the share index of the sidecar
SHARE_INDEX_CLAIM = 'share_index'


@dataclass
class RelayerAuth:
    """
    JWT credentials of the sidecar for given share index.
    Relayer has a separate secret for each share index.
    """

    share_index: int
    jwt_secret: bytes

    @classmethod
    def load(cls, share_index: int) -> 'RelayerAuth':
        return cls(
            share_index=share_index,
            jwt_secret=load_jwt_secret(get_jwt_secret_file(share_index)),
        )

    def get_headers(self) -> dict[str, str]:
        """
        Returns `Authorization` header with a new token.
        Relayer rejects tokens with stale `iat`, so the token is created for every request.
        """
        claims = {'iat': int(time()), SHARE_INDEX_CLAIM: self.share_index}
        token = jwt.encode(claims, self.jwt_secret, algorithm=JWT_ALGORITHM)
        return {'Authorization': f'Bearer {token}'}


def get_jwt_secret_file(share_index: int) -> str:
    if settings.relayer_jwt_secret_file_template:
        return settings.relayer_jwt_secret_file_template.format(share_index=share_index)
    return settings.relayer_jwt_secret_file


def load_jwt_secret(path: str) -> bytes:
    """
    Loads hex-encoded JWT secret from file, the same format as Engine API `jwt.hex`.
    """
    if not os.path.isfile(path):
        raise ValueError(f"Can't open Relayer JWT secret file. Path: {path}")

    with open(path, 'r', encoding='utf-8') as f:
        secret_hex = f.read().strip().removeprefix('0x')
    try:
        secret = unhexlify(secret_hex)
    except ValueError as e:
        raise ValueError(f'Relayer JWT secret must be a hex string. Path: {path}') from e

    if len(secret) < JWT_SECRET_MIN_LENGTH:
        raise ValueError(
            f'Relayer JWT secret must be at least {JWT_SECRET_MIN_LENGTH} bytes. Path: {path}'
        )
    return secret
