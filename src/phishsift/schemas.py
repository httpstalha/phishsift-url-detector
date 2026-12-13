"""Pydantic request schemas for the API."""

from __future__ import annotations

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096,
                     examples=["https://secure-jazzcash-login.xyz/verify"])


class BatchAnalyzeRequest(BaseModel):
    urls: list[str] = Field(min_length=1, max_length=500)
