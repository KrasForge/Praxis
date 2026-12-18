from datetime import datetime, timezone
import json
from typing import Any
from urllib.parse import quote, urlencode

from praxis.knowledge.context import ContextItem, ContextRequest, ContextResponse, bound_response
from praxis.transport.http import JSONTransport, TransportError

_KB_CONTRACT = "noesis-kb-v1"


def _decode_kb_items(reply: Any, domain: str) -> tuple[ContextItem, ...]:
    if not isinstance(reply, dict) or reply.get("contract") != _KB_CONTRACT or reply.get("domain") != domain:
        raise ValueError("noesis_contract_mismatch")
    as_of_ms, rows = reply["as_of_ms"], reply["data"]
    if type(as_of_ms) is not int or not isinstance(rows, list):
        raise ValueError("invalid_noesis_payload")
    observed_at = datetime.fromtimestamp(as_of_ms / 1000, timezone.utc).isoformat()
    items: list[ContextItem] = []
    for entry in rows:
        if not isinstance(entry, dict):
            raise ValueError("invalid_noesis_row")
        source_id = entry["id"] if "id" in entry else entry.get("document_id")
        if not isinstance(source_id, str) or not source_id:
            raise ValueError("missing_source_id")
        prov = {"noesis": {"contract": _KB_CONTRACT, "domain": domain, "as_of_ms": as_of_ms, "source": entry}}
        items.append(ContextItem(source_id, json.dumps(entry, ensure_ascii=False), observed_at, json.dumps(prov)))
    return tuple(items)


class NoesisContextProvider:
    def __init__(self, transport: JSONTransport):
        self.transport = transport

    async def query(self, request: ContextRequest) -> ContextResponse:
        if len(request.filters) != 1 or request.filters[0][0] != "domain":
            return ContextResponse("unavailable", reason="noesis_domain_filter_required")
        domain = request.filters[0][1]
        endpoint = f"/api/v1/kb/{quote(domain, safe='')}/search?{urlencode({'q': request.query, 'limit': request.max_results})}"
        try:
            items = _decode_kb_items(await self.transport.request("GET", endpoint), domain)
        except TransportError as err:
            return ContextResponse("unavailable", reason=f"noesis_{err.code}")
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError, OSError):
            return ContextResponse("unavailable", reason="noesis_invalid_response")
        return bound_response(request, ContextResponse("available", items))
