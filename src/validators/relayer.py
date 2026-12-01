import dataclasses
import logging
from typing import cast

from aiohttp import ClientResponse, ClientSession
from eth_typing import HexStr
from sw_utils.common import urljoin

from src.common.setup_logging import ExtendedLogger
from src.config import settings
from src.validators.auth import RelayerAuth
from src.validators.typings import PushSignaturesRequestItem

logger = cast(ExtendedLogger, logging.getLogger(__name__))


async def get_info(session: ClientSession) -> dict:
    url = urljoin(settings.relayer_endpoint, '/info')
    async with session.get(url) as res:
        res.raise_for_status()
        jsn = await res.json()
    return jsn


async def get_validators(session: ClientSession, auth: RelayerAuth) -> list[dict]:
    """
    Get validators from relayer to sign deposit and exit messages.
    """
    url = urljoin(settings.relayer_endpoint, '/validators')
    async with session.get(url, headers=auth.get_headers()) as res:
        _raise_for_status(res, auth)
        jsn = await res.json()
    return jsn['validators']


async def push_signatures(
    session: ClientSession,
    public_key_to_signatures: dict[HexStr, PushSignaturesRequestItem],
    auth: RelayerAuth,
) -> None:
    shares = [dataclasses.asdict(item) for item in public_key_to_signatures.values()]
    jsn = {'share_index': auth.share_index, 'shares': shares}
    logger.info('push signatures for share_index %s', auth.share_index)
    url = urljoin(settings.relayer_endpoint, '/signatures')
    async with session.post(url, json=jsn, headers=auth.get_headers()) as res:
        _raise_for_status(res, auth)


def _raise_for_status(res: ClientResponse, auth: RelayerAuth) -> None:
    if res.status == 401:
        logger.error(
            'Relayer rejected JWT token for share_index %s: check that the Relayer has '
            'the same secret in sidecar-<share_index>.hex file and that system clocks are in sync',
            auth.share_index,
        )
    res.raise_for_status()
