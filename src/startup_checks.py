import asyncio
import logging
from typing import cast

import aiohttp
from aiohttp import ClientResponseError, ClientTimeout

from src.common.setup_logging import ExtendedLogger
from src.config import settings
from src.validators import relayer
from src.validators.auth import RelayerAuth
from src.validators.tasks import get_share_indexes

logger = cast(ExtendedLogger, logging.getLogger(__name__))


async def startup_checks() -> None:
    info = await _wait_for_relayer_endpoint()
    _check_relayer_network(info)
    await _check_relayer_auth()


async def _wait_for_relayer_endpoint() -> dict:
    logger.info('Waiting for relayer endpoint %s', settings.relayer_endpoint)
    while True:
        try:
            async with aiohttp.ClientSession(
                timeout=ClientTimeout(settings.relayer_timeout)
            ) as session:
                info = await relayer.get_info(session)
            logger.info('Relayer endpoint is available')
            return info
        except Exception as e:
            logger.error_verbose(
                'Relayer endpoint check failed for %s: %s', settings.relayer_endpoint, e
            )
        await asyncio.sleep(settings.poll_interval)


def _check_relayer_network(info: dict) -> None:
    relayer_network = info['network']
    if relayer_network != settings.network:
        raise ValueError(
            f'Relayer network "{relayer_network}" does not match '
            f'Sidecar network "{settings.network}"'
        )


async def _check_relayer_auth() -> None:
    """
    Loads Relayer JWT secrets and checks that the Relayer accepts them.
    """
    async with aiohttp.ClientSession(timeout=ClientTimeout(settings.relayer_timeout)) as session:
        for share_index in get_share_indexes():
            auth = RelayerAuth.load(share_index)
            try:
                await relayer.get_validators(session, auth)
            except ClientResponseError as e:
                if e.status == 401:
                    raise RuntimeError(
                        f'Relayer rejected JWT token for share_index {share_index}'
                    ) from e
                logger.warning('Relayer JWT auth check failed: %s', e)
            except Exception as e:
                # Do not block startup on network errors, polling task retries anyway
                logger.warning('Relayer JWT auth check failed: %s', e)
    logger.info('Relayer JWT auth check finished')
