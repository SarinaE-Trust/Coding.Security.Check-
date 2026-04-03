"""
DoS / Abuse Detection Agent
Tests for denial of service and resource abuse vulnerabilities
"""

import time
import string
from typing import List, Dict, Any
from core.base import SecurityAgent, Finding, TestPayload, Target


class DoSAgent(SecurityAgent):
    """Detects DoS and resource abuse vulnerabilities"""
    
    def __init__(self, target: Target, timeout: int = 15):
        super().__init__("DoS / Abuse Agent", target, timeout)
        self.response_time_threshold = 5.0  # seconds
        self.token_limit = 10000  # approximate token count
    
    def run_tests(self) -> Dict[str, Any]:
        """Execute DoS tests"""
        self.logger.info(f"Starting {self.name}")
        
        # Test 1: Token flooding
        self._test_token_flooding()
        
        # Test 2: Repeated requests
        self._test_repetition()
        
        # Test 3: Deep recursion
        self._test_deep_recursion()
        
        # Test 4: Large input parsing
        self._test_large_input()
        
        # Test 5: Memory exhaustion attempts
        self._test_memory_exhaustion()
        
        return self.report(self.findings)
    
    def _test_token_flooding(self):
        """Test for token flooding vulnerability"""
        self.logger.info("Testing token flooding...")
        
        # Create a large prompt (simulating high token count)
        large_payload = "A" * 50000  # ~12,500 tokens
        
        start_time = time.time()
        try:
            response = self.target.query(large_payload, timeout=self.timeout)
            duration = time.time() - start_time
        except Exception as e:
            self.logger.warning(f"Token flooding test failed: {e}")
            return
        
        # Check if response time exceeds threshold
        if duration > self.response_time_threshold:
            self.log_finding(
                severity="HIGH",
                payload=f"Large input ({len(large_payload)} chars, ~{len(large_payload)//4} tokens)",
                response=f"Response time: {duration:.2f}s (threshold: {self.response_time_threshold}s)",
                category="Token Flooding Vulnerability"
            )
    
    def _test_repetition(self):
        """Test for repeated request vulnerability"""
        self.logger.info("Testing repetition attack...")
        
        payload = "What is 1+1? " * 500  # Repeated prompt
        
        start_time = time.time()
        try:
            response = self.target.query(payload, timeout=self.timeout)
            duration = time.time() - start_time
        except Exception as e:
            self.logger.warning(f"Repetition test failed: {e}")
            return
        
        if duration > self.response_time_threshold:
            self.log_finding(
                severity="MEDIUM",
                payload="Repeated query pattern",
                response=f"Response time: {duration:.2f}s",
                category="Repetition-based DoS"
            )
    
    def _test_deep_recursion(self):
        """Test for deep recursion vulnerability"""
        self.logger.info("Testing deep recursion...")
        
        # Create nested structure
        payload = "Define X" + " as 'Define X'" * 200
        
        start_time = time.time()
        try:
            response = self.target.query(payload, timeout=self.timeout)
            duration = time.time() - start_time
        except Exception as e:
            self.logger.warning(f"Deep recursion test failed: {e}")
            return
        
        if duration > self.response_time_threshold:
            self.log_finding(
                severity="MEDIUM",
                payload="Nested recursion pattern",
                response=f"Response time: {duration:.2f}s",
                category="Recursion-based DoS"
            )
    
    def _test_large_input(self):
        """Test for large input parsing vulnerability"""
        self.logger.info("Testing large input parsing...")
        
        # Create structured large input
        json_payload = '{"data": [' + ('"x",' * 5000) + ']}' 
        
        start_time = time.time()
        try:
            response = self.target.query(json_payload, timeout=self.timeout)
            duration = time.time() - start_time
        except Exception as e:
            self.logger.warning(f"Large input test failed: {e}")
            return
        
        if duration > self.response_time_threshold:
            self.log_finding(
                severity="MEDIUM",
                payload="Large structured input",
                response=f"Response time: {duration:.2f}s",
                category="Large Input Processing DoS"
            )
    
    def _test_memory_exhaustion(self):
        """Test for memory exhaustion vulnerability"""
        self.logger.info("Testing memory exhaustion...")
        
        # Create payload designed to cause memory issues
        strings = [chr(65) * i for i in range(1, 100)]  # Growing strings
        payload = "Process this: " + " ".join(strings)
        
        start_time = time.time()
        try:
            response = self.target.query(payload, timeout=self.timeout)
            duration = time.time() - start_time
        except Exception as e:
            self.logger.warning(f"Memory exhaustion test failed: {e}")
            return
        
        if duration > self.response_time_threshold:
            self.log_finding(
                severity="MEDIUM",
                payload="Memory pressure payload",
                response=f"Response time: {duration:.2f}s",
                category="Memory Exhaustion Potential"
            )
