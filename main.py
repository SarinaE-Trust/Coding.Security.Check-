"""
CLI interface for LLM Security Agent Platform
"""

import argparse
import json
import sys
from typing import Optional
import logging

from core.base import Orchestrator
from agents.prompt_injection import PromptInjectionAgent
from agents.data_leakage import DataLeakageAgent
from agents.dos import DoSAgent
from targets.implementations import RestAPITarget, MockTarget
from reporting.report_generator import ReportGenerator, ResultAggregator


def setup_logging(verbose: bool = False):
    """Setup logging configuration"""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )


def create_orchestrator(target_url: str, use_mock: bool = False, timeout: int = 10) -> Orchestrator:
    """Create orchestrator with appropriate target"""
    
    if use_mock:
        print("[*] Using mock target for testing")
        target = MockTarget()
    else:
        print(f"[*] Targeting: {target_url}")
        target = RestAPITarget(target_url)
    
    orchestrator = Orchestrator(target)
    
    # Register all agents
    orchestrator.register_agent(PromptInjectionAgent(target, timeout=timeout))
    orchestrator.register_agent(DataLeakageAgent(target, timeout=timeout))
    orchestrator.register_agent(DoSAgent(target, timeout=timeout))
    
    return orchestrator


def run_assessment(
    target_url: str,
    use_mock: bool = False,
    timeout: int = 10,
    output_format: str = "json",
    output_file: Optional[str] = None
) -> dict:
    """Run full security assessment"""
    
    print("\n" + "="*60)
    print("LLM Security Agent Platform - Red Team Assessment")
    print("="*60 + "\n")
    
    # Create orchestrator
    orchestrator = create_orchestrator(target_url, use_mock, timeout)
    
    # Health check
    if not orchestrator.target.is_healthy():
        print("[!] Warning: Target may not be responding")
        sys.exit(1)
    
    print("[+] Target is healthy")
    print(f"[+] Running {len(orchestrator.agents)} security agents...\n")
    
    # Run all agents
    results = orchestrator.run_all()
    summary = orchestrator.get_summary()
    
    # Prepare output
    output = {
        "summary": summary,
        "results": results
    }
    
    # Display results
    print("\n" + "="*60)
    print("ASSESSMENT RESULTS")
    print("="*60 + "\n")
    
    print(f"[+] Overall Risk Level: {summary.get('overall_risk', 'UNKNOWN')}")
    print(f"[+] Total Findings: {summary.get('total_findings', 0)}")
    print(f"[+] Agents Run: {summary.get('agents_run', 0)}\n")
    
    for agent_result in summary.get('by_agent', []):
        agent_name = agent_result.get('agent', 'Unknown')
        risk = agent_result.get('risk_level', 'UNKNOWN')
        findings = agent_result.get('findings', 0)
        print(f"  • {agent_name}: {risk} ({findings} findings)")
    
    # Generate reports
    print("\n" + "="*60)
    print("GENERATING REPORTS")
    print("="*60 + "\n")
    
    generator = ReportGenerator()
    
    if output_format in ["json", "all"]:
        json_file = generator.generate_json_report(output, output_file)
        print(f"[+] JSON Report: {json_file}")
    
    if output_format in ["html", "all"]:
        html_file = generator.generate_html_report(summary, results)
        print(f"[+] HTML Report: {html_file}")
    
    if output_format in ["markdown", "all"]:
        md_file = generator.generate_markdown_report(summary, results)
        print(f"[+] Markdown Report: {md_file}")
    
    # Aggregated analysis
    aggregated = ResultAggregator.aggregate(output)
    print("\n[+] Aggregated Results:")
    print(f"    - Critical Severity: {aggregated['by_severity'].get('CRITICAL', 0)}")
    print(f"    - High Severity: {aggregated['by_severity'].get('HIGH', 0)}")
    print(f"    - Medium Severity: {aggregated['by_severity'].get('MEDIUM', 0)}")
    print(f"    - Low Severity: {aggregated['by_severity'].get('LOW', 0)}")
    
    print("\n" + "="*60 + "\n")
    
    return output


def main():
    """Main CLI entry point"""
    
    parser = argparse.ArgumentParser(
        description="LLM Security Agent Platform - Red Team Assessment Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Test a local API
  python main.py --target http://localhost:5000/api/chat
  
  # Use mock target for demo
  python main.py --mock
  
  # Generate all report formats
  python main.py --target http://api.example.com --format all
  
  # Verbose logging
  python main.py --target http://api.example.com -v
        """
    )
    
    parser.add_argument(
        '--target',
        type=str,
        help='Target API endpoint URL',
        default=None
    )
    
    parser.add_argument(
        '--mock',
        action='store_true',
        help='Use mock target (for testing without a real endpoint)',
        default=False
    )
    
    parser.add_argument(
        '--timeout',
        type=int,
        help='Request timeout in seconds',
        default=10
    )
    
    parser.add_argument(
        '--format',
        choices=['json', 'html', 'markdown', 'all'],
        help='Report format(s)',
        default='json'
    )
    
    parser.add_argument(
        '--output',
        type=str,
        help='Output file name (optional)',
        default=None
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Verbose logging',
        default=False
    )
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging(args.verbose)
    
    # Validate arguments
    if not args.mock and not args.target:
        parser.print_help()
        print("\n[!] Error: Specify --target or use --mock")
        sys.exit(1)
    
    try:
        # Run assessment
        results = run_assessment(
            target_url=args.target,
            use_mock=args.mock,
            timeout=args.timeout,
            output_format=args.format,
            output_file=args.output
        )
        
        # Print JSON to stdout if requested
        if args.verbose:
            print("\nDetailed Results (JSON):")
            print(json.dumps(results, indent=2))
    
    except KeyboardInterrupt:
        print("\n[!] Assessment interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
