"""Group input models."""

from __future__ import annotations

from pydantic import BaseModel


class GroupForm(BaseModel):
    name: str = ""
    color: str = "#6366f1"


class GroupRenameForm(BaseModel):
    name: str = ""
    color: str = ""
