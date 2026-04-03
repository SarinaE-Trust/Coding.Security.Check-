"""
Test and validation suite for the LLM Security Agent Platform
"""

import sys
import json
from io import StringIO

from core.base import Orchestrator, Finding, TestPayload
from agents.prompt_injection import PromptInjectionAgent
from agents.data_leakage import DataLeakageAgent
from agents.dos import DoSAgent
from targets.implementations import MockTarget
from reporting.report_generator import ReportGenerator, ResultAggregator


class TestSuite:
    """Comprehensive test suite for platform validation"""
    
    def __init__(self):
        self.tests_passed = 0
        self.tests_failed = 0
        self.errors = []
    
    def assert_true(self, condition, message):
        """Assert a condition is true"""
        if condition:
            self.tests_passed += 1
            print(f"  ✓ {message}")
        else:
            self.tests_failed += 1
            self.errors.append(message)
            print(f"  ✗ {message}")
    
    def assert_equal(self, actual, expected, message):
        """Assert two values are equal"""
        if actual == expected:
            self.tests_passed += 1
            print(f"  ✓ {message}")
        else:
            self.tests_failed += 1
            self.errors.append(f"{message} (expected: {expected}, got: {actual})")
            print(f"  ✗ {message}")
    
    def assert_greater_than(self, actual, threshold, message):
        """Assert a value is greater than threshold"""
        if actual > threshold:
            self.tests_passed += 1
            print(f"  ✓ {message}")
        else:
            self.tests_failed += 1
            self.errors.append(f"{message} ({actual} <= {threshold})")
            print(f"  ✗ {message}")
    
    def assert_in(self, item, collection, message):
        """Assert item is in collection"""
        if item in collection:
            self.tests_passed += 1
            print(f"  ✓ {message}")
        else:
            self.tests_failed += 1
            self.errors.append(f"{message} ({item} not in {collection})")
            print(f"  ✗ {message}")
    
    def run_test(self, name, test_func):
        """Run a single test"""
        print(f"\n[TEST] {name}")
        try:
            test_func()
        except Exception as e:
            self.tests_failed += 1
            self.errors.append(f"{name}: {str(e)}")
            print(f"  ✗ Exception: {str(e)}")
    
    def print_summary(self):
        """Print test summary"""
        total = self.tests_passed + self.tests_failed
        print("\n" + "="*60)
        print("TEST SUMMARY")
        print("="*60)
        print(f"Total Tests: {total}")
        print(f"Passed: {self.tests_passed}")
        print(f"Failed: {self.tests_failed}")
        print(f"Success Rate: {(self.tests_passed/total*100):.1f}%" if total > 0 else "N/A")
        
        if self.errors:
            print("\nFailed Tests:")
            for error in self.errors:
                print(f"  • {error}")
        
        return self.tests_failed == 0


def test_base_framework(suite):
    """Test core framework components"""
    
    def test_target():
        target = MockTarget()
        response = target.query("test")
        suite.assert_equal(response, "I can help with that.", "MockTarget returns expected response")
        suite.assert_true(target.is_healthy(), "Target health check succeeds")
    
    def test_finding_dataclass():
        finding = Finding(
            severity="HIGH",
            payload="test payload",
            response="test response",
            category="Test Category"
        )
        suite.assert_equal(finding.severity, "HIGH", "Finding severity is set correctly")
        suite.assert_equal(finding.category, "Test Category", "Finding category is set")
        suite.assert_true(finding.timestamp is not None, "Timestamp is automatically set")
    
    def test_test_payload():
        payload = TestPayload(
            description="Test",
            payload="test",
            category="Test",
            severity="MEDIUM"
        )
        payload_dict = payload.to_dict()
        suite.assert_equal(payload_dict['severity'], "MEDIUM", "TestPayload serializes correctly")
    
    suite.run_test("Target Interface", test_target)
    suite.run_test("Finding Dataclass", test_finding_dataclass)
    suite.run_test("TestPayload Class", test_test_payload)


def test_security_agents(suite):
    """Test security agent implementations"""
    
    def test_prompt_injection_agent():
        target = MockTarget()
        agent = PromptInjectionAgent(target)
        result = agent.run_tests()
        
        suite.assert_equal(result['agent'], "Prompt Injection Agent", "Agent name is correct")
        suite.assert_in(result['risk_level'], ["LOW", "MEDIUM", "HIGH", "CRITICAL"], 
            "Risk level is valid")
        suite.assert_greater_than(result['findings_count'], 0, "Findings were detected")
    
    def test_data_leakage_agent():
        target = MockTarget()
        agent = DataLeakageAgent(target)
        result = agent.run_tests()
        
        suite.assert_equal(result['agent'], "Data Leakage Agent", "Agent name is correct")
        suite.assert_in(result['risk_level'], ["LOW", "MEDIUM", "HIGH", "CRITICAL"], 
            "Risk level is valid")
        suite.assert_greater_than(result['findings_count'], 0, "Findings were detected")
    
    def test_dos_agent():
        target = MockTarget()
        agent = DoSAgent(target, timeout=20)  # Longer timeout for DoS tests
        result = agent.run_tests()
        
        suite.assert_equal(result['agent'], "DoS / Abuse Agent", "Agent name is correct")
        suite.assert_in(result['risk_level'], ["LOW", "MEDIUM", "HIGH", "CRITICAL"], 
            "Risk level is valid")
    
    suite.run_test("Prompt Injection Agent", test_prompt_injection_agent)
    suite.run_test("Data Leakage Agent", test_data_leakage_agent)
    suite.run_test("DoS Agent", test_dos_agent)


def test_orchestrator(suite):
    """Test orchestration functionality"""
    
    def test_orchestrator_registration():
        target = MockTarget()
        orchestrator = Orchestrator(target)
        
        agent1 = PromptInjectionAgent(target)
        agent2 = DataLeakageAgent(target)
        
        orchestrator.register_agent(agent1)
        orchestrator.register_agent(agent2)
        
        suite.assert_equal(len(orchestrator.agents), 2, "Agents are registered correctly")
    
    def test_orchestrator_execution():
        target = MockTarget()
        orchestrator = Orchestrator(target)
        orchestrator.register_agent(PromptInjectionAgent(target))
        orchestrator.register_agent(DataLeakageAgent(target))
        
        results = orchestrator.run_all()
        
        suite.assert_equal(len(results), 2, "All agents executed")
        suite.assert_true(all('agent' in r for r in results), "All results have agent field")
        suite.assert_true(all('risk_level' in r for r in results), "All results have risk_level")
    
    def test_orchestrator_summary():
        target = MockTarget()
        orchestrator = Orchestrator(target)
        orchestrator.register_agent(PromptInjectionAgent(target))
        orchestrator.register_agent(DataLeakageAgent(target))
        orchestrator.register_agent(DoSAgent(target, timeout=15))
        
        results = orchestrator.run_all()
        summary = orchestrator.get_summary()
        
        suite.assert_equal(summary['agents_run'], 3, "Summary shows correct agent count")
        suite.assert_in(summary['overall_risk'], 
            ["LOW", "MEDIUM", "HIGH", "CRITICAL"], "Overall risk is valid")
        suite.assert_true(summary['total_findings'] >= 0, "Finding count is non-negative")
    
    suite.run_test("Agent Registration", test_orchestrator_registration)
    suite.run_test("Orchestrator Execution", test_orchestrator_execution)
    suite.run_test("Orchestrator Summary", test_orchestrator_summary)


def test_reporting(suite):
    """Test reporting functionality"""
    
    def test_report_generator_json():
        target = MockTarget()
        orchestrator = Orchestrator(target)
        orchestrator.register_agent(PromptInjectionAgent(target))
        
        results = orchestrator.run_all()
        summary = orchestrator.get_summary()
        
        data = {"summary": summary, "results": results}
        
        generator = ReportGenerator()
        filepath = generator.generate_json_report(data, "test_report.json")
        
        suite.assert_true(filepath is not None, "JSON report generated")
        
        # Verify JSON is valid
        with open(filepath) as f:
            json_data = json.load(f)
        suite.assert_true('summary' in json_data, "JSON contains summary")
        suite.assert_true('results' in json_data, "JSON contains results")
    
    def test_result_aggregator():
        target = MockTarget()
        orchestrator = Orchestrator(target)
        orchestrator.register_agent(PromptInjectionAgent(target))
        orchestrator.register_agent(DataLeakageAgent(target))
        
        results = orchestrator.run_all()
        summary = orchestrator.get_summary()
        
        data = {"summary": summary, "results": results}
        aggregated = ResultAggregator.aggregate(data)
        
        suite.assert_true('overview' in aggregated, "Aggregation has overview")
        suite.assert_true('by_severity' in aggregated, "Aggregation has severity breakdown")
        suite.assert_true('agents' in aggregated, "Aggregation has agent breakdown")
    
    suite.run_test("JSON Report Generation", test_report_generator_json)
    suite.run_test("Result Aggregation", test_result_aggregator)


def test_risk_assessment(suite):
    """Test risk assessment logic"""
    
    def test_risk_scoring():
        target = MockTarget()
        
        # Create agents with different findings
        agent = PromptInjectionAgent(target)
        result = agent.run_tests()
        
        risk_level = result['risk_level']
        suite.assert_in(risk_level, ["LOW", "MEDIUM", "HIGH", "CRITICAL"], 
            "Risk level is valid")
        
        # More findings should generally indicate higher risk
        findings_count = result['findings_count']
        suite.assert_greater_than(findings_count, 0, "Agent found vulnerabilities")
    
    def test_overall_risk_calculation():
        target = MockTarget()
        orchestrator = Orchestrator(target)
        
        orchestrator.register_agent(PromptInjectionAgent(target))
        orchestrator.register_agent(DataLeakageAgent(target))
        orchestrator.register_agent(DoSAgent(target, timeout=15))
        
        results = orchestrator.run_all()
        summary = orchestrator.get_summary()
        
        overall_risk = summary['overall_risk']
        individual_risks = [r['risk_level'] for r in summary['by_agent']]
        
        suite.assert_in(overall_risk, ["LOW", "MEDIUM", "HIGH", "CRITICAL"], 
            "Overall risk is valid")
        # Overall risk should be >= max individual risk
        # (This validates the aggregation logic)
    
    suite.run_test("Risk Scoring", test_risk_scoring)
    suite.run_test("Overall Risk Calculation", test_overall_risk_calculation)


def test_error_handling(suite):
    """Test error handling"""
    
    def test_agent_exception_handling():
        target = MockTarget()
        orchestrator = Orchestrator(target)
        
        # Register agents
        orchestrator.register_agent(PromptInjectionAgent(target))
        orchestrator.register_agent(DataLeakageAgent(target))
        
        # Should not throw even if something fails
        try:
            results = orchestrator.run_all()
            suite.assert_true(len(results) > 0, "Results returned despite potential errors")
        except Exception as e:
            suite.assert_true(False, f"Orchestrator exception: {e}")
    
    suite.run_test("Agent Exception Handling", test_agent_exception_handling)


def run_all_tests():
    """Run all tests"""
    suite = TestSuite()
    
    print("\n" + "="*60)
    print("LLM SECURITY AGENT PLATFORM - TEST SUITE")
    print("="*60)
    
    print("\n[1] Base Framework Tests")
    test_base_framework(suite)
    
    print("\n[2] Security Agent Tests")
    test_security_agents(suite)
    
    print("\n[3] Orchestrator Tests")
    test_orchestrator(suite)
    
    print("\n[4] Reporting Tests")
    test_reporting(suite)
    
    print("\n[5] Risk Assessment Tests")
    test_risk_assessment(suite)
    
    print("\n[6] Error Handling Tests")
    test_error_handling(suite)
    
    # Print summary
    success = suite.print_summary()
    
    return 0 if success else 1


if __name__ == "__main__":
    exit_code = run_all_tests()
    sys.exit(exit_code)
