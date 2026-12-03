# DVT-operator sidecar

DVT-Sidecar is a service which should be running on each DVT operator in DVT cluster.
Works in conjuction with [DVT-relayer](https://github.com/stakewise/dvt-relayer/).

DVT sidecar:

1. Loads distributed validator (DV) keystores.
2. Retrieves validator data from the Relayer.
3. Submits deposit signature shares and exit signature shares to the Relayer on behalf of DVT operators.

## Run in docker

1. `cp .env.example .env`
2. Fill .env file with appropriate values
3. Run container

```shell
docker run \
-u $(id -u):$(id -g) \
--env-file .env \
-v $(pwd)/data:/data \
europe-west4-docker.pkg.dev/stakewiselabs/public/dvt-operator-sidecar:v2.2.0
```

## Relayer authentication

Sidecar authenticates to the Relayer with JWT. Each sidecar has its own secret, bound to its share index: `node_index + 1` for Obol, operator ID for SSV.

1. The Relayer admin generates a secret for the sidecar: `openssl rand -hex 32 > sidecar-<share_index>.hex`, and keeps it in the Relayer `SIDECAR_JWT_SECRETS_DIR`
2. The sidecar operator receives the same secret and sets `RELAYER_JWT_SECRET_FILE` to its path, e.g. `/data/jwt.hex` in docker setup

The sidecar sends `Authorization: Bearer <token>` header. Token is signed with HS256 and contains `iat` (issued-at time, seconds) and `share_index` claims. The Relayer rejects tokens with `iat` differing from its time by more than 60 seconds, so keep system clocks in sync.

## Development

### Setup

1. Install [poetry](https://python-poetry.org/)
2. `poetry install`
3. `cp .env.example .env`
4. Fill .env file with appropriate values

### Run

1. `eval $(poetry env activate)`
2. `export PYTHONPATH=.`
3. `python src/app.py`

### Testing

This section is about integration testing, when sidecar works in conjunction with DVT Relayer and Stakewise Operator.

Running the whole cluster of DVT sidecars locally may be cumbersome.
For testing purpose single sidecar may work on behalf of several DVT operators.
So there are 2 ways to initialize environment: one for production and another one for testing.

Example of production setup for Obol:

```ini
OBOL_KEYSTORES_DIR_TEMPLATE=node0/validator_keys
OBOL_NODE_INDEX=0
```

In testing setup you can parametrize keystores path so that single sidecar will be using multiple keystores:

```ini
OBOL_KEYSTORES_DIR_TEMPLATE=node{node_index}/validator_keys
OBOL_NODE_INDEXES=0,1,2,3
RELAYER_JWT_SECRET_FILE_TEMPLATE=sidecar-jwt/sidecar-{share_index}.hex
```

Note that `share_index` is 1-based: `node_index + 1`.

Example of production setup for SSV:

```ini
SSV_OPERATOR_KEY_FILE=encrypted_private_key.json
SSV_OPERATOR_PASSWORD_FILE=password.txt
SSV_OPERATOR_ID=123
```

In testing setup you can parametrize SSV operator key path.
So that sidecar will be acting on behalf of multiple SSV operators.

```ini
SSV_OPERATOR_KEY_FILE_TEMPLATE=operator-{operator_id}/encrypted_private_key.json
SSV_OPERATOR_PASSWORD_FILE_TEMPLATE=operator-{operator_id}/password.txt
SSV_OPERATOR_IDS=123,456
RELAYER_JWT_SECRET_FILE_TEMPLATE=sidecar-jwt/sidecar-{share_index}.hex
```

For SSV `share_index` is the operator ID, e.g. `sidecar-jwt/sidecar-123.hex`.
