"""Require MCP form confirmation before contacting Okta for destructive actions."""

from loguru import logger
from mcp.server.elicitation import AcceptedElicitation
from mcp.server.fastmcp import Context
from pydantic import BaseModel, Field


class Confirmation(BaseModel):
    confirm: bool = Field(strict=True, description="Confirm this action on the specified resource.")


async def request_confirmation(ctx: Context, action: str) -> dict | None:
    """Return a refusal unless the client explicitly confirms this invocation."""
    try:
        params = ctx.request_context.session.client_params
        if params and params.capabilities.elicitation is not None:
            result = await ctx.elicit(message=action, schema=Confirmation)
            if isinstance(result, AcceptedElicitation) and result.data.confirm is True:
                return None
            return {"performed": False, "message": "Operation cancelled."}
    except Exception as exc:
        logger.warning("Confirmation unavailable ({})", type(exc).__name__)

    return {
        "performed": False,
        "confirmation_unavailable": True,
        "error": "This operation requires explicit human confirmation through MCP elicitation.",
    }
