"""
Shapes of the JSON the AI must return.

These Pydantic models are sent to Ollama as the `format` schema, so the
model is forced to answer in exactly this structure, and they are used
again to validate the answer before anything is shown to the user.
"""

from pydantic import BaseModel, Field


class KeyRisk(BaseModel):
    finding_ids: list[int] = Field(default_factory=list)
    risk: str = ""
    potential_impact: str = ""


class Relationship(BaseModel):
    finding_ids: list[int] = Field(default_factory=list)
    explanation: str = ""


class AttackPath(BaseModel):
    finding_ids: list[int] = Field(default_factory=list)
    description: str = ""


class RemediationNote(BaseModel):
    """The model explains a remediation group the application already built."""
    group: str = ""
    rationale: str = ""


class AIReportOutput(BaseModel):
    overall_assessment: str = ""
    key_risks: list[KeyRisk] = Field(default_factory=list)
    relationships: list[Relationship] = Field(default_factory=list)
    attack_paths: list[AttackPath] = Field(default_factory=list)
    remediation_notes: list[RemediationNote] = Field(default_factory=list)
    immediate_actions: list[str] = Field(default_factory=list)
    insufficient_evidence: list[str] = Field(default_factory=list)


class FindingExplanation(BaseModel):
    explanation: str = ""
    business_impact: str = ""
    before_you_change: list[str] = Field(default_factory=list)
    after_the_change: list[str] = Field(default_factory=list)
