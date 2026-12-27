
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4

from pydantic import BaseModel, Field, ConfigDict


class EventSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityEvent(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True
    )

    event_id: str = Field(
        default_factory=lambda: str(uuid4())
    )

    event_type: str = Field(
        min_length=1,
        max_length=100
    )

    source: str = Field(
        min_length=1,
        max_length=100
    )

    severity: EventSeverity

    description: str = Field(
        min_length=1,
        max_length=1000
    )

    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
