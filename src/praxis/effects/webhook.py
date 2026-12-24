from typing import Any

from praxis.effects import _client_rejection_reason, _keyed_path, _require_abs_path
from praxis.kernel.effect_service import EffectReceipt
from praxis.kernel.effects import Effect, EffectKind
from praxis.transport.http import JSONTransport, TransportError


def _external_id(payload: dict[str, Any]) -> str | None:
    value = payload.get("id")
    return value if isinstance(value, str) and value else None


class WebhookMessageAdapter:
    kind = EffectKind.MESSAGE_SEND

    def __init__(
        self,
        transport: JSONTransport,
        *,
        send_path: str = "/messages",
        status_path: str = "/messages",
    ):
        self.transport = transport
        self.send_path = _require_abs_path(send_path, "webhook paths must be absolute")
        self.status_path = _require_abs_path(status_path, "webhook paths must be absolute").rstrip("/")

    async def apply(self, effect: Effect) -> EffectReceipt:
        req_body: dict[str, Any] = {
            "destination": effect.target,
            "text": effect.payload["text"],
            "idempotency_key": effect.idempotency_key,
            # The receiver can ask the host whose process this is; the text itself proves nothing.
            "process_id": effect.process_id,
        }
        try:
            reply = await self.transport.request("POST", self.send_path, req_body)
        except TransportError as exc:
            reason = _client_rejection_reason(exc.status)
            if reason is not None:
                return EffectReceipt(False, reason)
            raise
        return EffectReceipt(True, "delivered", _external_id(reply))

    async def lookup(self, idempotency_key: str) -> EffectReceipt | None:
        try:
            reply = await self.transport.request("GET", _keyed_path(self.status_path, idempotency_key))
        except TransportError as exc:
            return EffectReceipt(False, "not_delivered") if exc.status == 404 else None
        if reply.get("delivered") is True:
            return EffectReceipt(True, "delivered", _external_id(reply))
        return None
