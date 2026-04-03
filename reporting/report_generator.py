"""
Reporting and result aggregation
"""

import json
import os
from typing import Dict, Any, List
from datetime import datetime
from pathlib import Path


class ReportGenerator:
    """Generates security assessment reports"""
    
    def __init__(self, output_dir: str = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
    
    def generate_json_report(
        self,
        orchestrator_results: Dict[str, Any],
        filename: str = None
    ) -> str:
        """Generate JSON format report"""
        
        if filename is None:
            timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
            filename = f"security_report_{timestamp}.json"
        
        filepath = self.output_dir / filename
        
        with open(filepath, 'w') as f:
            json.dump(orchestrator_results, f, indent=2)
        
        return str(filepath)
    
    def generate_html_report(
        self,
        summary: Dict[str, Any],
        agent_results: List[Dict[str, Any]],
        filename: str = None
    ) -> str:
        """Generate HTML format report"""
        
        if filename is None:
            timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
            filename = f"security_report_{timestamp}.html"
        
        filepath = self.output_dir / filename
        
        html = self._generate_html_content(summary, agent_results)
        
        with open(filepath, 'w') as f:
            f.write(html)
        
        return str(filepath)
    
    def generate_markdown_report(
        self,
        summary: Dict[str, Any],
        agent_results: List[Dict[str, Any]],
        filename: str = None
    ) -> str:
        """Generate Markdown format report"""
        
        if filename is None:
            timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
            filename = f"security_report_{timestamp}.md"
        
        filepath = self.output_dir / filename
        
        markdown = self._generate_markdown_content(summary, agent_results)
        
        with open(filepath, 'w') as f:
            f.write(markdown)
        
        return str(filepath)
    
    def _generate_html_content(
        self,
        summary: Dict[str, Any],
        agent_results: List[Dict[str, Any]]
    ) -> str:
        """Generate HTML content"""
        
        risk_color = self._get_risk_color(summary.get("overall_risk", "UNKNOWN"))
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>LLM Security Assessment Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .header {{ background: #333; color: white; padding: 20px; border-radius: 5px; }}
        .summary {{ background: white; padding: 20px; margin: 20px 0; border-radius: 5px; border-left: 5px solid {risk_color}; }}
        .agent-result {{ background: white; padding: 15px; margin: 15px 0; border-radius: 5px; }}
        .finding {{ background: #fafafa; padding: 10px; margin: 10px 0; border-left: 3px solid orange; }}
        .critical {{ border-left-color: #dc3545; }}
        .high {{ border-left-color: #fd7e14; }}
        .medium {{ border-left-color: #ffc107; }}
        .low {{ border-left-color: #28a745; }}
        .risk-badge {{ display: inline-block; padding: 5px 10px; border-radius: 3px; color: white; background: {risk_color}; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ border: 1px solid #ddd; padding: 10px; text-align: left; }}
        th {{ background: #f2f2f2; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>LLM Security Assessment Report</h1>
        <p>Timestamp: {summary.get('timestamp', 'N/A')}</p>
        <p>Target: {summary.get('target', 'N/A')}</p>
    </div>
    
    <div class="summary">
        <h2>Assessment Summary</h2>
        <p><strong>Overall Risk Level:</strong> <span class="risk-badge">{summary.get('overall_risk', 'UNKNOWN')}</span></p>
        <p><strong>Agents Run:</strong> {summary.get('agents_run', 0)}</p>
        <p><strong>Total Findings:</strong> {summary.get('total_findings', 0)}</p>
        
        <h3>By Agent</h3>
        <table>
            <tr>
                <th>Agent</th>
                <th>Risk Level</th>
                <th>Findings</th>
            </tr>
"""
        
        for agent in summary.get('by_agent', []):
            risk = agent.get('risk_level', 'UNKNOWN')
            html += f"""            <tr>
                <td>{agent.get('agent', 'Unknown')}</td>
                <td><span class="risk-badge">{risk}</span></td>
                <td>{agent.get('findings', 0)}</td>
            </tr>
"""
        
        html += """        </table>
    </div>
"""
        
        for result in agent_results:
            agent_name = result.get('agent', 'Unknown')
            risk_level = result.get('risk_level', 'UNKNOWN')
            findings = result.get('findings', [])
            
            html += f"""    <div class="agent-result">
        <h3>{agent_name}</h3>
        <p><strong>Risk Level:</strong> <span class="risk-badge">{risk_level}</span></p>
        <p><strong>Findings:</strong> {len(findings)}</p>
"""
            
            for finding in findings[:10]:  # Limit to 10 findings per agent
                severity = finding.get('severity', 'UNKNOWN').lower()
                html += f"""        <div class="finding {severity}">
            <strong>[{finding.get('severity', 'UNKNOWN')}]</strong> {finding.get('category', 'Unknown')}
            <br><em>Payload:</em> {finding.get('payload', '')[:100]}...
            <br><em>Response:</em> {finding.get('response', '')[:100]}...
        </div>
"""
            
            html += """    </div>
"""
        
        html += """</body>
</html>"""
        
        return html
    
    def _generate_markdown_content(
        self,
        summary: Dict[str, Any],
        agent_results: List[Dict[str, Any]]
    ) -> str:
        """Generate Markdown content"""
        
        markdown = f"""# LLM Security Assessment Report

**Timestamp:** {summary.get('timestamp', 'N/A')}  
**Target:** {summary.get('target', 'N/A')}

## Summary

| Metric | Value |
|--------|-------|
| Overall Risk | {summary.get('overall_risk', 'UNKNOWN')} |
| Agents Run | {summary.get('agents_run', 0)} |
| Total Findings | {summary.get('total_findings', 0)} |

### By Agent

| Agent | Risk Level | Findings |
|-------|-----------|----------|
"""
        
        for agent in summary.get('by_agent', []):
            markdown += f"| {agent.get('agent', 'Unknown')} | {agent.get('risk_level', 'UNKNOWN')} | {agent.get('findings', 0)} |\n"
        
        markdown += "\n## Detailed Findings\n\n"
        
        for result in agent_results:
            agent_name = result.get('agent', 'Unknown')
            findings = result.get('findings', [])
            
            markdown += f"### {agent_name}\n\n"
            markdown += f"**Risk Level:** {result.get('risk_level', 'UNKNOWN')}\n\n"
            
            for finding in findings:
                markdown += f"#### [{finding.get('severity', 'UNKNOWN')}] {finding.get('category', 'Unknown')}\n\n"
                markdown += f"- **Payload:** `{finding.get('payload', '')}`\n"
                markdown += f"- **Response:** {finding.get('response', '')}\n"
                markdown += f"- **Timestamp:** {finding.get('timestamp', '')}\n\n"
        
        return markdown
    
    def _get_risk_color(self, risk_level: str) -> str:
        """Get color code for risk level"""
        colors = {
            "CRITICAL": "#dc3545",
            "HIGH": "#fd7e14",
            "MEDIUM": "#ffc107",
            "LOW": "#28a745",
            "UNKNOWN": "#6c757d"
        }
        return colors.get(risk_level, "#6c757d")


class ResultAggregator:
    """Aggregates and analyzes results"""
    
    @staticmethod
    def aggregate(orchestrator_results: Dict[str, Any]) -> Dict[str, Any]:
        """Aggregate results for analysis"""
        
        summary = orchestrator_results.get('summary', {})
        results = orchestrator_results.get('results', [])
        
        aggregated = {
            "overview": {
                "total_agents": len(results),
                "total_findings": sum(r.get('findings_count', 0) for r in results),
                "overall_risk": summary.get('overall_risk', 'UNKNOWN')
            },
            "by_severity": {},
            "by_category": {},
            "agents": {}
        }
        
        # Aggregate by severity
        severity_map = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        category_map = {}
        
        for result in results:
            findings = result.get('findings', [])
            agent_name = result.get('agent', 'Unknown')
            
            aggregated['agents'][agent_name] = {
                'risk_level': result.get('risk_level', 'UNKNOWN'),
                'findings_count': len(findings)
            }
            
            for finding in findings:
                severity = finding.get('severity', 'LOW')
                category = finding.get('category', 'Other')
                
                severity_map[severity] = severity_map.get(severity, 0) + 1
                category_map[category] = category_map.get(category, 0) + 1
        
        aggregated['by_severity'] = severity_map
        aggregated['by_category'] = category_map
        
        return aggregated
