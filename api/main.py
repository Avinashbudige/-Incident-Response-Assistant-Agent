from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from enum import Enum
from datetime import datetime
import uuid

# Import our backend components
from services.llm_client import LLMClient
from services.stores import VectorStore, IncidentStore
from services.safety_engine import SafetyChecker
from agents.incident_agent import IncidentAnalysisAgent

app = FastAPI(
    title="Incident Response Assistant",
    description="AI-powered incident analysis and response guidance",
    version="1.0.0"
)

# ─── Enums ───────────────────────────────────────────────

class IncidentClass(str, Enum):
    SERVICE_DEGRADATION = "service_degradation"
    INFRASTRUCTURE_FAILURE = "infrastructure_failure"
    SECURITY_INCIDENT = "security_incident"
    DEPLOYMENT_REGRESSION = "deployment_regression"
    DATA_ANOMALY = "data_anomaly"
    UNKNOWN = "unknown"

class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

# ─── Request/Response Schemas ──────────────────────────

class IncidentRequest(BaseModel):
    incident_id: Optional[str] = None
    alert_text: str = Field(..., min_length=10, max_length=10000)
    service: str
    severity_hint: Optional[Severity] = None
    timestamp: Optional[datetime] = None
    metadata: Optional[Dict[str, Any]] = None
    source: str = "api"  # api, webhook, email, pagerduty

class ProbableCause(BaseModel):
    cause: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence: str
    historical_precedent: Optional[str] = None

class NextStep(BaseModel):
    action: str
    automation_safe: bool
    requires_approval: bool
    estimated_time: str
    runbook_link: Optional[str] = None

class IncidentResponse(BaseModel):
    incident_id: str
    incident_class: IncidentClass
    probable_causes: List[ProbableCause]
    impact_summary: str
    next_steps: List[NextStep]
    automation_safe: bool
    confidence: float
    safety_flags: List[str]
    requires_human_review: bool
    estimated_resolution_time: Optional[str] = None
    similar_incidents: Optional[List[str]] = None
    processed_at: datetime

# ─── Agent Initialization ─────────────────────────────────

# In a real app, these would be initialized with config
llm_client = LLMClient()
vector_store = VectorStore()
incident_store = IncidentStore()
safety_checker = SafetyChecker()

agent = IncidentAnalysisAgent(
    llm_client=llm_client,
    vector_store=vector_store,
    incident_store=incident_store,
    safety_checker=safety_checker
)

# ─── Endpoints ───────────────────────────────────────────

@app.post("/incident-analyze", response_model=IncidentResponse)
async def analyze_incident(request: IncidentRequest):
    """
    Main incident analysis endpoint.
    Accepts incident alert, returns classification, causes, and recommendations.
    """
    try:
        result = await agent.analyze(request)
        # Save to PostgreSQL database
        await incident_store.save_incident(result, request.model_dump())
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/incidents/{incident_id}")
async def get_incident(incident_id: str):
    """Retrieve incident analysis and resolution status."""
    incident_data = await incident_store.get_incident(incident_id)
    if not incident_data:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident_data

@app.post("/incidents/{incident_id}/feedback")
async def submit_feedback(
    incident_id: str,
    actual_class: IncidentClass,
    resolution: str,
    feedback: str
):
    """Submit human feedback for model improvement."""
    await incident_store.save_feedback(incident_id, actual_class.value, resolution, feedback)
    return {"status": "Feedback received and saved"}

@app.get("/incidents/{incident_id}/similar")
async def get_similar_incidents(incident_id: str, limit: int = 5):
    """Find historically similar incidents and their resolutions."""
    return {"similar_incidents": []}

@app.get("/health")
def health_check():
    return {"status": "ok"}
