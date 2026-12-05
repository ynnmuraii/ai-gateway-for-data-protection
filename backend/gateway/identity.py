import base64
import hashlib
import re
import time

import jwt
from sqlalchemy import text

from gateway.protocol import GatewayError, load_json


def unique_header(request, name: str, required=True):
    values = request.headers.getlist(name)
    if len(values) != 1:
        if not required and not values:
            return None
        raise GatewayError(401 if name != "x-openwebui-chat-id" else 400, "invalid_identity")
    if len(values[0]) > 8192:
        raise GatewayError(401, "invalid_identity")
    return values[0]


def verify_claims(token: str, settings, trust: dict | None = None) -> dict:
    issuer = trust["jwt_issuer"] if trust else "open-webui"
    algorithm = trust["jwt_algorithm"] if trust else "HS256"
    max_lifetime = int(trust["max_token_lifetime_seconds"]) if trust else 300
    clock_skew = int(trust["clock_skew_seconds"]) if trust else 60
    secret = settings.resolve_identity_secret(trust["jwt_secret_ref"]) if trust else settings.identity_secret
    try:
        parts = token.split(".")
        if len(parts) != 3 or len(token) > 8192:
            raise ValueError("jwt")
        for part in parts[:2]:
            decoded = load_json(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
            if not isinstance(decoded, dict):
                raise TypeError("jwt")
        claims = jwt.decode(
            token,
            secret,
            algorithms=[algorithm],
            issuer=issuer,
            options={"require": ["iss", "sub", "iat", "exp"], "verify_aud": False},
            leeway=clock_skew,
        )
        now = time.time()
        if (
            not isinstance(claims["sub"], str)
            or not 1 <= len(claims["sub"]) <= 255
            or type(claims["iat"]) is not int
            or type(claims["exp"]) is not int
            or not 0 < claims["exp"] - claims["iat"] <= max_lifetime
            or claims["iat"] > now + clock_skew
            or claims["exp"] <= now
        ):
            raise ValueError("claims")
        return claims
    except GatewayError as exc:
        if 400 <= exc.status_code < 500:
            raise GatewayError(401, "invalid_identity") from None
        raise
    except (jwt.PyJWTError, ValueError, TypeError):
        raise GatewayError(401, "invalid_identity") from None


def authenticate(request, chat=False):
    auth = unique_header(request, "authorization")
    if not auth.startswith("Bearer ") or not 20 <= len(auth[7:]) <= 512:
        raise GatewayError(401, "invalid_identity")
    # Plain forwarded identity is never an alternative authority.
    if any(
        request.headers.getlist(k)
        for k in (
            "x-openwebui-user-id",
            "x-openwebui-user-email",
            "x-openwebui-user-role",
            "x-openwebui-user-name",
        )
    ):
        raise GatewayError(401, "invalid_identity")
    user_jwt = unique_header(request, "x-openwebui-user-jwt")
    chat_id = None
    if chat:
        chat_id = unique_header(request, "x-openwebui-chat-id", False)
        if chat_id is None or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", chat_id):
            raise GatewayError(400, "conversation_scope_required")
    with request.app.state.engine.connect() as conn:
        trust = (
            conn.execute(
                text(
                    "SELECT jwt_issuer, jwt_algorithm, jwt_secret_ref, max_token_lifetime_seconds, clock_skew_seconds "
                    "FROM trusted_identity_settings WHERE singleton"
                )
            )
            .mappings()
            .first()
        )
        if trust is None:
            raise GatewayError(503, "identity_settings_unavailable")
        claims = verify_claims(user_jwt, request.app.state.settings, dict(trust))
        row = (
            conn.execute(
                text("""SELECT i.id AS integration_id, e.id AS external_identity_id,
              e.user_id, e.external_subject FROM client_integrations i
              JOIN external_identities e ON e.integration_id=i.id
              JOIN users u ON u.id=e.user_id
              WHERE i.bearer_key_hash=:digest AND i.enabled AND e.external_subject=:sub
              AND e.revoked_at IS NULL AND u.enabled"""),
                {"digest": hashlib.sha256(auth[7:].encode()).digest(), "sub": claims["sub"]},
            )
            .mappings()
            .first()
        )
    if row is None:
        raise GatewayError(403, "identity_not_allowed")
    return dict(row) | {"issuer": trust["jwt_issuer"], "sub": claims["sub"], "chat_id": chat_id}
