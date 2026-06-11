from typing import TypedDict, Annotated, Optional, List, Dict, Any
from dataclasses import dataclass
import operator
import json
from datetime import datetime
import uuid

from langgraph.graph import StateGraph, END

# Import services
from services.llm_client import LLMClient
from services.stores import VectorStore, IncidentStore
from services.safety_engine import SafetyChecker

class IncidentState(TypedDict):
    """State maintained across incident analysis pipeline."""
    incident_id: str
    alert_text: str
    service: str
    severity_hint: Optional[str]
    metadata: Dict[str, Any]
    
    # Analysis outputs
    classification: Optional[Dict]
    probable_causes: Annotated[List[Dict], operator.add]
    impact_assessment: Optional[Dict]
    recommended_steps: Annotated[List[Dict], operator.add]
    
    # Safety and confidence
    safety_flags: Annotated[List[str], operator.add]
    confidence_scores: Dict[str, float]
    requires_human_review: bool
    overall_confidence: float
    
    # Historical context
    similar_incidents: Optional[List[Dict]]
    relevant_runbooks: Optional[List[str]]
    
    errors: Annotated[List[str], operator.add]


class IncidentAnalysisAgent:
    """LangGraph agent for incident analysis and response guidance."""
    
    def __init__(
        self,
        llm_client: LLMClient,
        vector_store: VectorStore,
        incident_store: IncidentStore,
        safety_checker: SafetyChecker
    ):
        self.llm = llm_client
        self.vector_store = vector_store
        self.incident_store = incident_store
        self.safety = safety_checker
        self.graph = self._build_graph()
    
    def _build_graph(self) -> StateGraph:
        """Build incident analysis state machine."""
        workflow = StateGraph(IncidentState)
        
        # Analysis nodes
        workflow.add_node("ingest", self._ingest_node)
        workflow.add_node("classify", self._classify_node)
        workflow.add_node("correlate", self._correlate_node)
        workflow.add_node("analyze_causes", self._analyze_causes_node)
        workflow.add_node("assess_impact", self._assess_impact_node)
        workflow.add_node("recommend_steps", self._recommend_steps_node)
        workflow.add_node("safety_check", self._safety_check_node)
        workflow.add_node("finalize", self._finalize_node)
        
        # Flow
        workflow.set_entry_point("ingest")
        workflow.add_edge("ingest", "classify")
        workflow.add_edge("classify", "correlate")
        workflow.add_edge("correlate", "analyze_causes")
        workflow.add_edge("analyze_causes", "assess_impact")
        workflow.add_edge("assess_impact", "recommend_steps")
        workflow.add_edge("recommend_steps", "safety_check")
        workflow.add_edge("safety_check", "finalize")
        workflow.add_edge("finalize", END)
        
        return workflow.compile()
    
    async def _ingest_node(self, state: IncidentState) -> Dict:
        """Parse and validate incoming incident data."""
        # Normalize alert text
        alert_text = state["alert_text"].strip()
        
        # Extract structured signals from raw text
        signals = self._extract_signals(alert_text)
        
        return {
            "alert_text": alert_text,
            "metadata": {
                **state.get("metadata", {}),
                "extracted_signals": signals
            }
        }
    
    async def _classify_node(self, state: IncidentState) -> Dict:
        """Classify incident type using LLM with few-shot examples."""
        prompt = self._build_classification_prompt(
            alert_text=state["alert_text"],
            service=state["service"],
            signals=state["metadata"]["extracted_signals"]
        )
        
        try:
            result = await self.llm.classify(prompt)
            
            return {
                "classification": {
                    "incident_class": result["class"],
                    "confidence": result["confidence"],
                    "reasoning": result["reasoning"]
                }
            }
        except Exception as e:
            return {
                "classification": {
                    "incident_class": "unknown",
                    "confidence": 0.0,
                    "reasoning": f"Classification failed: {str(e)}"
                },
                "errors": [f"Classification error: {str(e)}"]
            }
    
    async def _correlate_node(self, state: IncidentState) -> Dict:
        """Find historically similar incidents for context."""
        
        # Search vector store for similar incidents using Mem0
        similar = await self.vector_store.similarity_search(
            query=state["alert_text"],
            filters={"service": state["service"]},
            limit=5
        )
        
        # Fetch resolution details
        similar_with_resolutions = []
        for inc in similar:
            resolution = await self.incident_store.get_resolution(inc["incident_id"])
            similar_with_resolutions.append({
                **inc,
                "resolution": resolution
            })
        
        return {
            "similar_incidents": similar_with_resolutions
        }
    
    async def _analyze_causes_node(self, state: IncidentState) -> Dict:
        """Analyze probable causes using alert text and historical context."""
        prompt = f"Analyze causes for: {state['alert_text']}"
        try:
            result = await self.llm.analyze(prompt)
            return {
                "probable_causes": result["causes"]
            }
        except Exception as e:
            return {
                "probable_causes": [],
                "errors": [f"Cause analysis error: {str(e)}"]
            }
    
    async def _assess_impact_node(self, state: IncidentState) -> Dict:
        """Assess business and technical impact."""
        prompt = f"Assess the impact of this incident: {state['alert_text']}"
        result = await self.llm.generate(prompt)
        return {
            "impact_assessment": {
                "summary": result,
                "severity": state.get("severity_hint", "medium")
            }
        }
    
    async def _recommend_steps_node(self, state: IncidentState) -> Dict:
        """Recommend next steps with safety considerations."""
        prompt = f"Recommend next steps for this incident: {state['alert_text']}"
        result = await self.llm.generate(prompt)
        
        # Parse and validate recommendations
        steps = self._parse_recommendations(result)
        
        return {
            "recommended_steps": steps
        }
    
    async def _safety_check_node(self, state: IncidentState) -> Dict:
        """Apply safety rules to all recommendations."""
        flags = []
        requires_review = False
        
        # Check classification confidence
        if state.get("classification", {}).get("confidence", 0) < 0.7:
            flags.append("low_classification_confidence")
            requires_review = True
        
        # Check for high-severity incidents
        if state.get("severity_hint") in ["critical", "high"]:
            flags.append("high_severity_requires_human")
            requires_review = True
        
        # Check each recommendation for safety
        modified_steps = []
        for step in state.get("recommended_steps", []):
            # Make a copy to avoid mutating the dict directly if not intended
            step_copy = step.copy()
            step_flags = self.safety.check_step(step_copy)
            flags.extend(step_flags)
            
            if step_copy.get("automation_safe", False) and step_flags:
                # Override automation if safety flags found
                step_copy["automation_safe"] = False
                step_copy["requires_approval"] = True
            
            modified_steps.append(step_copy)
        
        # Check for known dangerous patterns
        dangerous_patterns = [
            "delete", "drop", "truncate", "restart all",
            "rollback production", "disable security"
        ]
        
        alert_lower = state["alert_text"].lower()
        for pattern in dangerous_patterns:
            if pattern in alert_lower:
                flags.append(f"potentially_dangerous_context:{pattern}")
                requires_review = True
        
        return {
            "safety_flags": flags,
            "requires_human_review": requires_review,
            "recommended_steps": modified_steps
        }
    
    async def _finalize_node(self, state: IncidentState) -> Dict:
        """Calculate final confidence and format output."""
        # Aggregate confidence scores
        classification_conf = state.get("classification", {}).get("confidence", 0.0)
        causes = state.get("probable_causes", [])
        causes_conf = sum(c.get("confidence", 0.0) for c in causes) / max(len(causes), 1)
        safety_score = 1.0 if not state.get("requires_human_review", True) else 0.5
        
        scores = {
            "classification": classification_conf,
            "causes": causes_conf,
            "safety": safety_score
        }
        
        overall = sum(scores.values()) / len(scores)
        
        return {
            "confidence_scores": scores,
            "overall_confidence": overall
        }
    
    def _extract_signals(self, alert_text: str) -> Dict[str, Any]:
        """Extract structured signals from raw alert text."""
        signals = {
            "metrics": [],
            "services_mentioned": [],
            "threshold_breaches": [],
            "error_patterns": []
        }
        
        # Extract metrics (e.g., "latency > 500ms")
        import re
        metric_pattern = r'(\w+)\s*([<>]=?)\s*(\d+(?:\.\d+)?)\s*(\w+)'
        for match in re.finditer(metric_pattern, alert_text):
            signals["metrics"].append({
                "name": match.group(1),
                "operator": match.group(2),
                "value": float(match.group(3)),
                "unit": match.group(4)
            })
        
        # Extract service names
        service_pattern = r'\b(\w+-(?:api|service|db|cache|queue))\b'
        signals["services_mentioned"] = re.findall(service_pattern, alert_text)
        
        return signals
    
    def _build_classification_prompt(self, alert_text: str, service: str, signals: Dict) -> str:
        """Build few-shot classification prompt dynamically using local JSON."""
        import os, json
        examples_path = os.path.join(os.path.dirname(__file__), '..', 'data', 'few_shot_examples.json')
        examples_text = ""
        try:
            with open(examples_path, 'r') as f:
                examples = json.load(f)
                for i, ex in enumerate(examples, 1):
                    examples_text += f"{i}. Alert: \"{ex['alert']}\"\n   Service: {ex['service']}\n   → {ex['class']} ({ex['reasoning']})\n\n"
        except FileNotFoundError:
            examples_text = "No examples available.\n"
            
        return f"Classify this incident alert into one of the known categories.\n\nExamples:\n{examples_text}\nAlert: {alert_text}\nService: {service}\nSignals: {signals}"
    
    def _parse_recommendations(self, raw: str) -> List[Dict]:
        """Parse LLM output into structured recommendations."""
        try:
            return json.loads(raw)
        except:
            return []
    
    async def analyze(self, request) -> Dict[str, Any]:
        """Run complete incident analysis pipeline."""
        initial_state: IncidentState = {
            "incident_id": request.incident_id or f"INC-{uuid.uuid4().hex[:6]}",
            "alert_text": request.alert_text,
            "service": request.service,
            "severity_hint": request.severity_hint,
            "metadata": request.metadata or {},
            
            "classification": None,
            "probable_causes": [],
            "impact_assessment": None,
            "recommended_steps": [],
            
            "safety_flags": [],
            "confidence_scores": {},
            "requires_human_review": False,
            "overall_confidence": 0.0,
            
            "similar_incidents": None,
            "relevant_runbooks": None,
            
            "errors": []
        }
        
        final_state = await self.graph.ainvoke(
            initial_state,
            config={"configurable": {"thread_id": initial_state["incident_id"]}}
        )
        
        return self._format_response(final_state)
    
    def _format_response(self, state: IncidentState) -> Dict[str, Any]:
        """Format final state into API response."""
        return {
            "incident_id": state["incident_id"],
            "incident_class": state.get("classification", {}).get("incident_class", "unknown"),
            "probable_causes": state.get("probable_causes", []),
            "impact_summary": state.get("impact_assessment", {}).get("summary", "Unable to assess impact"),
            "next_steps": state.get("recommended_steps", []),
            "automation_safe": not state.get("requires_human_review", True) and all(
                s.get("automation_safe", False) 
                for s in state.get("recommended_steps", [])
            ),
            "confidence": state.get("overall_confidence", 0.0),
            "safety_flags": state.get("safety_flags", []),
            "requires_human_review": state.get("requires_human_review", True),
            "similar_incidents": [
                s["incident_id"] for s in state.get("similar_incidents", [])
            ],
            "processed_at": datetime.utcnow()
        }
