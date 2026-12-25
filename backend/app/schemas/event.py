from datetime import datetime, timezone
from typing import Literal
from pydantic import BaseModel, Field, IPvAnyAddress

class SecurityEvent(BaseModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source: Literal["linux", "windows", "application", "network", "lab"]
    event_type: str = Field(min_length=2, max_length=100)
    host: str = Field(min_length=1, max_length=255)
    username: str | None = Field(default=None, max_length=255)
    src_ip: IPvAnyAddress | None = None
    message: str = Field(min_length=1, max_length=4000)
    raw: str | None = Field(default=None, max_length=8000)

class EventBatch(BaseModel):
    events: list[SecurityEvent] = Field(min_length=1, max_length=500)
