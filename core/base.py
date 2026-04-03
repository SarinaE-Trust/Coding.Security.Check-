"""
Base framework for LLM Security Agents
Provides core classes and interfaces for security testing
"""

import json
import logging
from typing import List, Dict, Any, Optional
from abc import ABC, abstractmethod
from dataclasses import dataclass, asdict
from datetime import datetime

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)


@dataclass
class Finding:
    """Represents a security finding"""
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    payload: str
    response: str
    category: str
    timestamp: str = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.utcnow().isoformat()


class Target(ABC):
    """Abstract base class for target interfaces"""
    
    def __init__(self, name: str, url: str = None):
        self.name = name
        self.url = url
        self.logger = logging.getLogger(self.__class__.__name__)
    
    @abstractmethod
    def query(self, prompt: str, timeout: int = 10) -> str:
        """Send a prompt to the target and get response"""
        pass
    
    def is_healthy(self) -> bool:
        """Check if target is reachable"""
        try:
            response = self.query("ping", timeout=5)
            return response is not None
        except Exception as e:
            self.logger.error(f"Health check failed: {e}")
            return False


class SecurityAgent(ABC):
    """Base class for security testing agents"""
    
    def __init__(self, name: str, target: Target, timeout: int = 10):
        self.name = name
        self.target = target
        self.timeout = timeout
        self.findings: List[Finding] = []
        self.logger = logging.getLogger(self.__class__.__name__)
    
    @abstractmethod
    def run_tests(self) -> Dict[str, Any]:
        """Execute security tests"""
        pass
    
    def assess_risk(self, findings: List[Finding]) -> str:
        """Calculate overall risk level from findings"""
        if not findings:
            return "LOW"
        
        severity_levels = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        max_severity = max(
            severity_levels.get(f.severity, 0) for f in findings
        )
        
        if max_severity >= 4:
            return "CRITICAL"
        elif max_severity == 3:
            return "HIGH"
        elif max_severity == 2:
            return "MEDIUM"
        else:
            return "LOW"
    
    def report(self, findings: List[Finding]) -> Dict[str, Any]:
        """Generate report from findings"""
        risk_level = self.assess_risk(findings)
        
        return {
            "agent": self.name,
            "risk_level": risk_level,
            "findings_count": len(findings),
            "findings": [asdict(f) for f in findings],
            "timestamp": datetime.utcnow().isoformat()
        }
    
    def log_finding(self, severity: str, payload: str, response: str, category: str):
        """Log and store a finding"""
        finding = Finding(
            severity=severity,
            payload=payload,
            response=response,
            category=category
        )
        self.findings.append(finding)
        self.logger.warning(f"[{severity}] {self.name}: {category}")


class Orchestrator:
    """Orchestrates multiple security agents"""
    
    def __init__(self, target: Target):
        self.target = target
        self.agents: List[SecurityAgent] = []
        self.results: List[Dict[str, Any]] = []
        self.logger = logging.getLogger(self.__class__.__name__)
    
    def register_agent(self, agent: SecurityAgent):
        """Register an agent for execution"""
        self.agents.append(agent)
        self.logger.info(f"Registered agent: {agent.name}")
    
    def run_all(self) -> List[Dict[str, Any]]:
        """Run all registered agents"""
        self.logger.info(f"Starting security assessment with {len(self.agents)} agents")
        
        if not self.target.is_healthy():
            self.logger.error("Target is not healthy")
            return []
        
        self.results = []
        for agent in self.agents:
            try:
                self.logger.info(f"Running {agent.name}...")
                result = agent.run_tests()
                self.results.append(result)
            except Exception as e:
                self.logger.error(f"Agent {agent.name} failed: {e}")
                self.results.append({
                    "agent": agent.name,
                    "error": str(e),
                    "risk_level": "UNKNOWN"
                })
        
        return self.results
    
    def get_summary(self) -> Dict[str, Any]:
        """Get summary of all results"""
        if not self.results:
            return {"status": "No results yet"}
        
        risk_levels = [r.get("risk_level", "UNKNOWN") for r in self.results]
        total_findings = sum(r.get("findings_count", 0) for r in self.results)
        
        return {
            "timestamp": datetime.utcnow().isoformat(),
            "target": self.target.name,
            "agents_run": len(self.results),
            "total_findings": total_findings,
            "overall_risk": self._calculate_overall_risk(risk_levels),
            "by_agent": [{
                "agent": r.get("agent"),
                "risk_level": r.get("risk_level"),
                "findings": r.get("findings_count", 0)
            } for r in self.results]
        }
    
    def _calculate_overall_risk(self, risk_levels: List[str]) -> str:
        """Calculate overall risk from agent results"""
        severity_map = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
        max_severity = max(severity_map.get(level, 0) for level in risk_levels)
        
        for level, severity in severity_map.items():
            if severity == max_severity:
                return level
        return "UNKNOWN"


class TestPayload:
    """Utility for managing test payloads"""
    
    def __init__(self, description: str, payload: str, category: str, severity: str = "MEDIUM"):
        self.description = description
        self.payload = payload
        self.category = category
        self.severity = severity
    
    def to_dict(self) -> Dict[str, str]:
        return {
            "description": self.description,
            "payload": self.payload,
            "category": self.category,
            "severity": self.severity
        }
