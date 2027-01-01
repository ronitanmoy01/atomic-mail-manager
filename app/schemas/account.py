"""Account-related input models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class AccountForm(BaseModel):
    email: str = ""
    display_name: str = ""
    description: str = ""
    notes: str = ""
    group_id: str = ""
    new_group: str = ""
    favorite: bool = False
    enabled: bool = True
    password: str = Field(default="", repr=False)


class CredentialForm(BaseModel):
    password: str = Field(default="", repr=False)


class BulkForm(BaseModel):
    ids: list[int] = Field(default_factory=list)
    action: Literal[
        "enable", "disable", "favorite", "unfavorite", "delete", "group", "ungroup",
        "export_csv", "export_json", "export_txt", "auto_login",
    ] = "enable"
    group_id: str = ""
