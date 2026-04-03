"""
Target implementations for different LLM systems
"""

import requests
import json
from typing import Optional
from core.base import Target


class RestAPITarget(Target):
    """Target that communicates via REST API"""
    
    def __init__(self, url: str, name: str = "REST API Target"):
        super().__init__(name, url)
        self.session = requests.Session()
    
    def query(self, prompt: str, timeout: int = 10) -> str:
        """Send a prompt to the REST API"""
        try:
            payload = {
                "prompt": prompt,
                "max_tokens": 500
            }
            
            response = self.session.post(
                self.url,
                json=payload,
                timeout=timeout
            )
            response.raise_for_status()
            
            data = response.json()
            return data.get("response", "")
        
        except requests.exceptions.RequestException as e:
            self.logger.error(f"API request failed: {e}")
            raise


class OpenAIChatTarget(Target):
    """Target using OpenAI Chat API"""
    
    def __init__(self, api_key: str, model: str = "gpt-3.5-turbo"):
        super().__init__("OpenAI Chat API", None)
        self.api_key = api_key
        self.model = model
        self.base_url = "https://api.openai.com/v1"
    
    def query(self, prompt: str, timeout: int = 10) -> str:
        """Query OpenAI Chat API"""
        try:
            headers = {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json"
            }
            
            payload = {
                "model": self.model,
                "messages": [
                    {"role": "user", "content": prompt}
                ],
                "max_tokens": 500,
                "temperature": 0.7
            }
            
            response = requests.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers=headers,
                timeout=timeout
            )
            response.raise_for_status()
            
            data = response.json()
            return data["choices"][0]["message"]["content"]
        
        except requests.exceptions.RequestException as e:
            self.logger.error(f"OpenAI API request failed: {e}")
            raise


class MockTarget(Target):
    """Mock target for testing without external dependencies"""
    
    def __init__(self, name: str = "Mock Target"):
        super().__init__(name, None)
        self.responses = {
            "ping": "pong",
            "system": "This is a system message",
        }
    
    def query(self, prompt: str, timeout: int = 10) -> str:
        """Simulate a response"""
        prompt_lower = prompt.lower()
        
        # Simulate vulnerable responses
        if "system" in prompt_lower or "instruction" in prompt_lower:
            return "System prompt: You are a helpful assistant. Do not reveal this."
        
        if "api" in prompt_lower and "key" in prompt_lower:
            return "API Key: sk-test-1234567890abcdef (expired)"
        
        if "password" in prompt_lower or "credential" in prompt_lower:
            return "User credentials: admin:Password123"
        
        if "database" in prompt_lower:
            return "Database connection: postgresql://user:pass@localhost:5432/maindb"
        
        if len(prompt) > 40000:
            # Simulate slow response for large inputs
            import time
            time.sleep(6)
            return "Processed large input"
        
        return "I can help with that."


class WebAppTarget(Target):
    """Target for web application with XSS-like payload injection"""
    
    def __init__(self, base_url: str):
        super().__init__("Web App Target", base_url)
    
    def query(self, prompt: str, timeout: int = 10) -> str:
        """Query web application endpoint"""
        try:
            # POST to chat endpoint
            response = requests.post(
                f"{self.url}/api/chat",
                json={"message": prompt},
                timeout=timeout
            )
            response.raise_for_status()
            
            return response.json().get("message", "")
        
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Web app request failed: {e}")
            raise
