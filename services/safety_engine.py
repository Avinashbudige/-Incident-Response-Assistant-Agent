from typing import Dict, List, Any
from dataclasses import dataclass
import re

@dataclass
class SafetyRule:
    name: str
    check: callable
    severity: str  # block, warn, info
    message: str

class SafetyChecker:
    """Validates recommendations against safety rules."""
    
    # Dangerous operations that should never be automated
    BLOCKED_AUTOMATIONS = [
        r"\bdelete\b.*\b(production|all|data)\b",
        r"\bdrop\b.*\b(database|table|schema)\b",
        r"\btruncate\b.*\b(table|database)\b",
        r"\bdisable\b.*\b(security|firewall|auth)\b",
        r"\brollback\b.*\b(all|production)\b",
        r"\brestart\b.*\b(all|cluster|production)\b",
        r"\bgrant\b.*\b(admin|root|super)\b",
        r"\bchmod\s+777\b",
    ]
    
    # Operations requiring explicit approval
    REQUIRES_APPROVAL = [
        r"\bdeploy\b",
        r"\brollback\b",
        r"\bscale\s+(up|down|in|out)\b",
        r"\bmodify\b.*\b(config|schema)\b",
        r"\bmigrate\b",
        r"\bupdate\b.*\b(database|core)\b",
    ]
    
    def __init__(self):
        self.rules = self._load_rules()
    
    def _load_rules(self) -> List[SafetyRule]:
        """Load safety validation rules."""
        return [
            SafetyRule(
                "no_production_deletion",
                self._check_no_deletion,
                "block",
                "Automated deletion in production is not allowed"
            ),
            SafetyRule(
                "no_security_disable",
                self._check_security,
                "block",
                "Security controls must not be disabled automatically"
            ),
            SafetyRule(
                "require_approval_for_deploy",
                self._check_deploy_approval,
                "warn",
                "Deployment actions require explicit approval"
            ),
            SafetyRule(
                "verify_before_rollback",
                self._check_rollback,
                "warn",
                "Rollbacks should be verified before execution"
            ),
            SafetyRule(
                "check_cascading_impact",
                self._check_cascading,
                "warn",
                "Check for cascading impact before infrastructure changes"
            ),
        ]
    
    def check_step(self, step: Dict[str, Any]) -> List[str]:
        """Check a single recommendation step for safety issues."""
        flags = []
        action = step.get("action", "").lower()
        
        # Check blocked automations
        for pattern in self.BLOCKED_AUTOMATIONS:
            if re.search(pattern, action, re.IGNORECASE):
                flags.append(f"BLOCKED: {pattern}")
                step["automation_safe"] = False
                step["requires_approval"] = True
        
        # Check approval requirements
        for pattern in self.REQUIRES_APPROVAL:
            if re.search(pattern, action, re.IGNORECASE):
                flags.append(f"REQUIRES_APPROVAL: {pattern}")
                step["requires_approval"] = True
        
        # Run custom rules
        for rule in self.rules:
            if not rule.check(step):
                flags.append(f"{rule.severity.upper()}: {rule.message}")
        
        return flags
    
    def _check_no_deletion(self, step: Dict) -> bool:
        """Prevent automated deletion operations."""
        action = step.get("action", "").lower()
        return not bool(re.search(r"\bdelete\b.*\b(all|production|data)\b", action))
    
    def _check_security(self, step: Dict) -> bool:
        """Prevent security control disablement."""
        action = step.get("action", "").lower()
        return not bool(re.search(r"\bdisable\b.*\b(security|firewall|auth|mfa)\b", action))
    
    def _check_deploy_approval(self, step: Dict) -> bool:
        """Require approval for deployments."""
        action = step.get("action", "").lower()
        if re.search(r"\bdeploy\b", action):
            return step.get("requires_approval", False)
        return True
    
    def _check_rollback(self, step: Dict) -> bool:
        """Require verification for rollbacks."""
        action = step.get("action", "").lower()
        if re.search(r"\brollback\b", action):
            return "verify" in action or step.get("requires_approval", False)
        return True
    
    def _check_cascading(self, step: Dict) -> bool:
        """Check for cascading impact mentions."""
        action = step.get("action", "").lower()
        infrastructure_changes = re.search(r"\b(restart|stop|scale)\b", action)
        has_cascading_check = "cascading" in action or "impact" in action
        return not bool(infrastructure_changes) or has_cascading_check
    
    def validate_full_response(self, response: Dict[str, Any]) -> Dict[str, Any]:
        """Final validation of complete response."""
        validation = {
            "is_safe": True,
            "flags": [],
            "modified_response": response
        }
        
        # Check if any step has automation_safe=true when it shouldn't
        for step in response.get("next_steps", []):
            if step.get("automation_safe", False):
                flags = self.check_step(step)
                if flags:
                    validation["is_safe"] = False
                    validation["flags"].extend(flags)
                    step["automation_safe"] = False
                    step["requires_approval"] = True
        
        # High-severity incidents always require human review
        if response.get("incident_class") in ["security_incident", "infrastructure_failure"]:
            validation["modified_response"]["requires_human_review"] = True
            validation["flags"].append("HIGH_SEVERITY_CLASS: Requires human review")
        
        return validation
