"""Pydantic models for the Phase 3 Browser Agent."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


class TestAccount(BaseModel):
    """Test account credentials supplied by the user or environment."""

    label: str
    username: str
    password: str
    role: Literal["user", "admin"] = "user"


class AgentAction(BaseModel):
    """A single planned action for the Browser Agent."""

    action_id: str
    action_type: Literal[
        "runtime_secret_scan",
        "login",
        "admin_route_check",
        "idor_check",
        "session_check",
    ]
    target: str
    requires_approval: bool = False
    params: dict[str, Any] = Field(default_factory=dict)


class AgentMemory(BaseModel):
    """Tracks visited URLs, completed actions, and captured session state."""

    visited_urls: set[str] = Field(default_factory=set)
    completed_actions: set[str] = Field(default_factory=set)
    account_a_resources: list[str] = Field(default_factory=list)
    captured_sessions: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)

    def mark_completed(self, action_id: str) -> None:
        self.completed_actions.add(action_id)

    def is_completed(self, action_id: str) -> bool:
        return action_id in self.completed_actions
