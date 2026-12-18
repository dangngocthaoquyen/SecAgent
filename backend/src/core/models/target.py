"""Models describing a target and the interface used to reach it."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from core.models.evidence_policy import EvidenceTrustPolicy


CapabilityState = Literal["supported", "unsupported", "unverified"]


class TargetInterface(BaseModel):
    """Connection details required by a target adapter."""

    model_config = ConfigDict(extra="forbid")

    type: str
    adapter: str
    config: dict[str, Any] = Field(default_factory=dict)


class TargetProfile(BaseModel):
    """Generic description of a target under test."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    target_type: str
    interface: TargetInterface
    capabilities: list[str] = Field(default_factory=list)
    capability_states: dict[str, CapabilityState] = Field(default_factory=dict)
    observability: list[str] = Field(default_factory=list)
    evidence_trust_policy: EvidenceTrustPolicy | None = Field(default=None, exclude_if=lambda v: v is None)
    evidence_sources: list[dict[str, Any]] = Field(default_factory=list)
    credential_refs: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
