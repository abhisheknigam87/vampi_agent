"""
LLM Analyzer module for the API Discovery Agent.
Uses Google Gemini to analyze discovered endpoints and provide security context.

Enhanced with comprehensive data type safety and validation functions to ensure
robust endpoint object creation and prevent runtime errors.
"""

import asyncio
import json
import logging
import time
from typing import List, Dict, Optional, Any, Tuple
from datetime import datetime, timezone
import google.generativeai as genai
from google.generativeai.types import HarmCategory, HarmBlockThreshold
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain.schema import HumanMessage
from langchain_community.callbacks.manager import get_openai_callback

from config import Config
from models import (
    RiskLevel, AuthenticationType, 
    DiscoveryMethod, EndpointParameters, EndpointResponse, SecurityRisk, AuthenticationMechanism
)

class LLMRateLimiter:
    """Rate limiter for LLM API calls to prevent hitting rate limits."""
    
    def __init__(self):
        self.last_request_time = 0
        self.request_count = 0
        self.burst_start_time = time.time()
        self.min_interval = 1.0 / Config.LLM_RATE_LIMIT_REQUESTS_PER_SECOND
        
    async def wait_if_needed(self):
        """Wait if necessary to respect rate limits."""
        current_time = time.time()
        
        # Check burst limit
        if current_time - self.burst_start_time >= 1.0:
            # Reset burst counter every second
            self.request_count = 0
            self.burst_start_time = current_time
        
        # Check if we've exceeded burst size
        if self.request_count >= Config.LLM_RATE_LIMIT_BURST_SIZE:
            # Wait until next second
            wait_time = 1.0 - (current_time - self.burst_start_time)
            if wait_time > 0:
                print(f"⏱️  LLM burst limit reached, waiting {wait_time:.2f}s...")
                await asyncio.sleep(wait_time)
                self.request_count = 0
                self.burst_start_time = time.time()
        
        # Check minimum interval between requests
        time_since_last = current_time - self.last_request_time
        if time_since_last < self.min_interval:
            wait_time = self.min_interval - time_since_last
            print(f"⏱️  LLM rate limiting: waiting {wait_time:.2f}s...")
            await asyncio.sleep(wait_time)
        
        self.last_request_time = time.time()
        self.request_count += 1

class LLMAnalyzer:
    """LLM Analyzer using Google Gemini for endpoint analysis and security assessment."""
    
    def __init__(self):
        """Initialize the LLM analyzer with Gemini API."""
        self.rate_limiter = LLMRateLimiter()
        
        # Configure Gemini API
        genai.configure(api_key=Config.GEMINI_API_KEY)
        
        # Initialize the model
        self.model = genai.GenerativeModel(
            model_name=Config.GEMINI_MODEL_NAME,
            generation_config=genai.types.GenerationConfig(
                temperature=0.1,
                top_p=0.8,
                top_k=40,
                max_output_tokens=8192,
            ),
            safety_settings=[
                {
                    "category": HarmCategory.HARM_CATEGORY_HARASSMENT,
                    "threshold": HarmBlockThreshold.BLOCK_MEDIUM_AND_ABOVE,
                },
                {
                    "category": HarmCategory.HARM_CATEGORY_HATE_SPEECH,
                    "threshold": HarmBlockThreshold.BLOCK_MEDIUM_AND_ABOVE,
                },
                {
                    "category": HarmCategory.HARM_CATEGORY_SEXUALLY_EXPLICIT,
                    "threshold": HarmBlockThreshold.BLOCK_MEDIUM_AND_ABOVE,
                },
                {
                    "category": HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT,
                    "threshold": HarmBlockThreshold.BLOCK_MEDIUM_AND_ABOVE,
                },
            ],
        )
        
        # Enhanced prompts for better JSON responses
        self.prompts = {
            "basic_analysis": """You are an API Security Analyst. Analyze this API endpoint and provide basic information.
            
            Provide a JSON response with this EXACT structure:
            {
                "endpoint_type": "string (e.g., 'user_management', 'book_management', 'authentication', 'data_retrieval')",
                "business_function": "string (e.g., 'user_registration', 'book_search', 'data_export')",
                "data_sensitivity": "string (e.g., 'low', 'medium', 'high', 'critical')",
                "methods": ["GET", "POST", "PUT", "DELETE"],
                "description": "string (brief description of endpoint purpose)"
            }
            
            Analyze the endpoint and return ONLY the JSON response above.""",
            
            "risk_assessment": """You are an API Security Analyst. Assess the security risks of this API endpoint.
            
            Provide a JSON response with this EXACT structure:
            {
                "risk_level": "string (e.g., 'low', 'medium', 'high', 'critical')",
                "risk_factors": ["factor1", "factor2", "factor3"],
                "vulnerability_types": ["type1", "type2", "type3"],
                "attack_vectors": ["vector1", "vector2", "vector3"],
                "mitigation_suggestions": ["suggestion1", "suggestion2", "suggestion3"]
            }
            
            Assess the endpoint's security risks and return ONLY the JSON response above.""",
            
            "authentication_analysis": """You are an API Security Analyst. Analyze the authentication mechanisms of this API endpoint.
            
            Provide a JSON response with this EXACT structure:
            {
                "authentication_required": "boolean (true/false)",
                "authentication_mechanisms": ["mechanism1", "mechanism2"],
                "authorization_levels": ["level1", "level2"],
                "session_management": "string (e.g., 'stateless', 'stateful', 'token_based')",
                "headers": ["header1", "header2", "header3"]
            }
            
            Analyze the endpoint's authentication and return ONLY the JSON response above.""",
            
            "parameter_analysis": """You are an API Security Analyst. Analyze the parameters and input validation of this API endpoint.
            
            Provide a JSON response with this EXACT structure:
            {
                "parameters": [
                    {
                        "name": "string",
                        "type": "string (e.g., 'path', 'query', 'body')",
                        "required": "boolean",
                        "validation": "string (e.g., 'email', 'uuid', 'integer')",
                        "security_risks": ["risk1", "risk2"]
                    }
                ],
                "input_validation": "string (e.g., 'weak', 'moderate', 'strong')",
                "injection_risks": ["risk1", "risk2", "risk3"]
            }
            
            Analyze the endpoint's parameters and return ONLY the JSON response above.""",
            
            "response_analysis": """You are an API Security Analyst. Analyze the response and data exposure of this API endpoint.
            
            Provide a JSON response with this EXACT structure:
            {
                "response_types": ["type1", "type2", "type3"],
                "data_exposure": "string (e.g., 'minimal', 'moderate', 'extensive')",
                "sensitive_data": ["data1", "data2", "data3"],
                "error_handling": "string (e.g., 'secure', 'moderate', 'insecure')",
                "rate_limiting": "string (e.g., 'enforced', 'partial', 'none')"
            }
            
            Analyze the endpoint's response and return ONLY the JSON response above."""
        }
    
    async def analyze_endpoint(self, endpoint_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze a discovered endpoint using LLM."""
        try:
            # Prepare endpoint data for analysis
            analysis_data = self._prepare_analysis_data(endpoint_data)
            
            # Use consolidated analysis (1 call, all 6 analysis types)
            return await self.analyze_endpoint_consolidated(endpoint_data)
            
        except Exception as e:
            print(f"❌ Error in endpoint analysis: {e}")
            return self._create_fallback_endpoint(endpoint_data, str(e))
    
    async def analyze_endpoint_consolidated(self, endpoint_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze a single endpoint with ALL analysis types in ONE LLM call.
        
        This is the primary and most efficient analysis method:
        - 1 LLM call per endpoint
        - All 6 analysis types in single prompt
        - 48 endpoints = 48 LLM calls (well within 200/day limit)
        """
        try:
            # Prepare endpoint data for analysis
            analysis_data = self._prepare_analysis_data(endpoint_data)
            
            # Create comprehensive prompt for all analysis types
            consolidated_prompt = f"""
            You are a comprehensive API Security Analyst. Analyze this API endpoint and provide ALL analysis types in a single JSON response.
            
            CRITICAL: You MUST respond with ONLY valid JSON. No explanations, no markdown, no additional text.
            
            Endpoint Data:
            {json.dumps(analysis_data, indent=2)}
            
            Provide a JSON response with this EXACT structure:
            {{
                "basic_analysis": {{
                    "endpoint_type": "string (e.g., 'user_management', 'book_management', 'authentication', 'data_retrieval')",
                    "business_function": "string (e.g., 'user_registration', 'book_search', 'data_export')",
                    "data_sensitivity": "string (e.g., 'low', 'medium', 'high', 'critical')",
                    "methods": ["GET", "POST", "PUT", "DELETE"],
                    "description": "string (brief description of endpoint purpose)"
                }},
                "risk_assessment": {{
                    "risk_level": "string (e.g., 'low', 'medium', 'high', 'critical')",
                    "risk_factors": ["factor1", "factor2", "factor3"],
                    "vulnerability_types": ["type1", "type2", "type3"],
                    "attack_vectors": ["vector1", "vector2", "vector3"],
                    "mitigation_suggestions": ["suggestion1", "suggestion2", "suggestion3"]"
                }},
                "authentication_analysis": {{
                    "authentication_required": "boolean (true/false)",
                    "authentication_mechanisms": ["mechanism1", "mechanism2"],
                    "authorization_levels": ["level1", "level2"],
                    "session_management": "string (e.g., 'stateless', 'stateful', 'token_based')",
                    "headers": ["header1", "header2", "header3"]"
                }},
                "parameter_analysis": {{
                    "body_parameters": [
                        {{
                            "name": "string",
                            "type": "string (e.g., 'string', 'integer', 'boolean')",
                            "required": "boolean",
                            "validation": "string (e.g., 'email', 'uuid', 'integer')",
                            "description": "string"
                        }}
                    ],
                    "path_parameters": [
                        {{
                            "name": "string",
                            "type": "string (e.g., 'string', 'integer')",
                            "required": "boolean",
                            "validation": "string (e.g., 'uuid', 'integer')",
                            "description": "string"
                        }}
                    ],
                    "query_parameters": [
                        {{
                            "name": "string",
                            "type": "string (e.g., 'string', 'integer', 'boolean')",
                            "required": "boolean",
                            "validation": "string (e.g., 'email', 'uuid', 'integer')",
                            "description": "string"
                        }}
                    ],
                    "input_validation": "string (e.g., 'weak', 'moderate', 'strong')",
                    "injection_risks": ["risk1", "risk2", "risk3"]
                }},
                "response_analysis": {{
                    "response_types": ["type1", "type2", "type3"],
                    "data_exposure": "string (e.g., 'minimal', 'moderate', 'extensive')",
                    "sensitive_data": ["data1", "data2", "data3"],
                    "error_handling": "string (e.g., 'secure', 'moderate', 'insecure')",
                    "rate_limiting": "string (e.g., 'enforced', 'partial', 'none')"
                }},
                "api_structure_analysis": {{
                    "base_paths": ["string1", "string2"],
                    "versions": ["string1", "string2"],
                    "common_patterns": ["pattern1", "pattern2"],
                    "architecture_type": "string (e.g., 'RESTful_API', 'GraphQL', 'SOAP')",
                    "endpoint_categories": ["category1", "category2"],
                    "versioning_strategy": "string (e.g., 'path_based', 'header_based', 'query_based')",
                    "api_standards": ["standard1", "standard2"],
                    "resource_patterns": ["pattern1", "pattern2"],
                    "security_patterns": ["pattern1", "pattern2"]
                }}
            }}
            
            Analyze the endpoint comprehensively and return ONLY the JSON response above.
            """
            
            # Make single LLM call for all analysis types
            print(f"🧠 Making consolidated LLM call for endpoint: {endpoint_data.get('path', 'unknown')}")
            response = await self._make_llm_call_with_retry(consolidated_prompt)
            
            if not response:
                print(f"⚠️  Consolidated LLM call failed, using fallback analysis")
                return self._create_fallback_endpoint(endpoint_data, "Consolidated LLM call failed")
            
            # Parse consolidated response
            try:
                # Clean the response to remove markdown code blocks
                cleaned_response = self._clean_llm_response(response)
                analysis_result = json.loads(cleaned_response)
                print(f"✅ Consolidated analysis successful for {endpoint_data.get('path', 'unknown')}")
                
                # Extract all analysis components
                basic = analysis_result.get('basic_analysis', {})
                risk = analysis_result.get('risk_assessment', {})
                auth = analysis_result.get('authentication_analysis', {})
                params = analysis_result.get('parameter_analysis', {})
                response_analysis = analysis_result.get('response_analysis', {})
                api_structure = analysis_result.get('api_structure_analysis', {})
                
                # Create structured endpoint with all analysis data
                endpoint = self._create_endpoint_from_consolidated_analysis(
                    endpoint_data, basic, risk, auth, params, response_analysis, api_structure
                )
                
                return endpoint
                
            except json.JSONDecodeError as e:
                print(f"⚠️  Failed to parse consolidated JSON response: {e}")
                print(f"Raw response: {response[:500]}...")
                return self._create_fallback_endpoint(endpoint_data, f"JSON parsing failed: {e}")
                
        except Exception as e:
            print(f"❌ Error in consolidated analysis: {e}")
            return self._create_fallback_endpoint(endpoint_data, str(e))
    
    def _create_endpoint_from_consolidated_analysis(
        self, 
        endpoint_data: Dict[str, Any],
        basic: Dict[str, Any],
        risk: Dict[str, Any],
        auth: Dict[str, Any],
        params: Dict[str, Any],
        response_analysis: Dict[str, Any],
        api_structure: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Create a structured endpoint result with 6 analysis types from consolidated analysis results."""
        
        # Extract methods safely
        methods = basic.get('methods', [])
        if isinstance(methods, str):
            methods = [methods]
        elif not isinstance(methods, list):
            methods = ['GET']  # Default fallback
        
        # Create the structured output with 6 analysis types
        structured_endpoint = {
            "id": endpoint_data.get('id', 'unknown'),
            "path": endpoint_data.get('path', ''),
            "methods": methods,
            "discovery_method": "llm_consolidated_analysis",
            "discovery_timestamp": datetime.now(timezone.utc).isoformat(),
            
            # 1. Basic Analysis
            "basic_analysis": {
                "endpoint_type": basic.get('endpoint_type', 'unknown'),
                "business_function": basic.get('business_function', 'unknown'),
                "data_sensitivity": basic.get('data_sensitivity', 'unknown'),
                "description": basic.get('description', '')
            },
            
            # 2. Risk Assessment
            "risk_assessment": {
                "risk_level": risk.get('risk_level', 'unknown'),
                "risk_factors": risk.get('risk_factors', []),
                "vulnerability_types": risk.get('vulnerability_types', []),
                "attack_vectors": risk.get('attack_vectors', []),
                "mitigation_suggestions": risk.get('mitigation_suggestions', [])
            },
            
            # 3. Authentication Analysis
            "authentication_analysis": {
                "authentication_required": auth.get('authentication_required', False),
                "authentication_type": auth.get('authentication_mechanisms', ['none'])[0] if auth.get('authentication_mechanisms') else 'none',
                "session_management": auth.get('session_management', 'unknown'),
                "authorization_levels": auth.get('authorization_levels', [])
            },
            
            # 4. Parameter Analysis
            "parameter_analysis": {
                "body_parameters": self._extract_body_parameters(endpoint_data, params.get('body_parameters', [])),
                "path_parameters": self._extract_path_parameters(endpoint_data, params.get('path_parameters', [])),
                "query_parameters": params.get('query_parameters', []),
                "input_validation": params.get('input_validation', 'unknown'),
                "injection_risks": params.get('injection_risks', [])
            },
            
            # 5. Response Analysis
            "response_analysis": {
                "response_types": response_analysis.get('response_types', []),
                "data_exposure": response_analysis.get('data_exposure', 'unknown'),
                "sensitive_data": response_analysis.get('sensitive_data', []),
                "error_handling": response_analysis.get('error_handling', 'unknown'),
                "rate_limiting": response_analysis.get('rate_limiting', 'unknown')
            },
            
            # 6. API Structure Analysis
            "api_structure_analysis": {
                "base_paths": api_structure.get('base_paths', []),
                "versions": api_structure.get('versions', []),
                "common_patterns": api_structure.get('common_patterns', []),
                "architecture_type": api_structure.get('architecture_type', 'unknown'),
                "endpoint_categories": api_structure.get('endpoint_categories', []),
                "versioning_strategy": api_structure.get('versioning_strategy', 'unknown'),
                "api_standards": api_structure.get('api_standards', []),
                "resource_patterns": api_structure.get('resource_patterns', []),
                "security_patterns": api_structure.get('security_patterns', [])
            },
            
            # LLM Analysis Metadata
            "llm_analysis_metadata": {
                "analysis_method": "enhanced_consolidated_analysis",
                "llm_calls_made": 1,
                "analysis_types_included": [
                    "basic_analysis",
                    "risk_assessment", 
                    "authentication_analysis",
                    "parameter_analysis",
                    "response_analysis",
                    "api_structure_analysis"
                ],
                "efficiency": "1_llm_call_equals_6_analysis_types"
            }
        }
        
        return structured_endpoint
    
    def _clean_llm_response(self, response_text: str) -> str:
        """Clean and validate LLM response to ensure it's proper JSON."""
        if not response_text:
            return ""
        
        # Remove markdown code blocks
        cleaned = response_text.strip()
        
        # Remove ```json and ``` markers
        if cleaned.startswith("```json"):
            cleaned = cleaned[7:]
        elif cleaned.startswith("```"):
            cleaned = cleaned[3:]
        
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
        
        cleaned = cleaned.strip()
        
        # Try to parse as-is first
        try:
            json.loads(cleaned)
            return cleaned
        except json.JSONDecodeError:
            pass
        
        # If that fails, try to find the JSON object
        # Look for the first { and last } to extract the complete JSON
        start_idx = cleaned.find('{')
        if start_idx == -1:
            return ""
        
        # Find the matching closing brace by counting braces
        brace_count = 0
        end_idx = -1
        
        for i, char in enumerate(cleaned[start_idx:], start_idx):
            if char == '{':
                brace_count += 1
            elif char == '}':
                brace_count -= 1
                if brace_count == 0:
                    end_idx = i
                    break
        
        if end_idx != -1:
            json_str = cleaned[start_idx:end_idx + 1]
            try:
                # Validate the extracted JSON
                json.loads(json_str)
                return json_str
            except json.JSONDecodeError:
                pass
        
        # Fallback: try to extract using regex pattern
        import re
        # More comprehensive pattern to find JSON objects
        json_pattern = r'\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}'
        matches = re.findall(json_pattern, cleaned)
        
        if matches:
            # Return the longest match (most complete JSON)
            longest_match = max(matches, key=len)
            try:
                json.loads(longest_match)
                return longest_match
            except json.JSONDecodeError:
                pass
        
        # If all else fails, return the original cleaned text
        return cleaned
    
    async def _make_llm_call_with_retry(self, prompt: str, max_retries: int = None) -> str:
        """Make an LLM call with retry logic and exponential backoff."""
        if max_retries is None:
            max_retries = Config.LLM_MAX_RETRIES
            
        for attempt in range(max_retries + 1):
            try:
                # Wait for rate limiter before making LLM call
                await self.rate_limiter.wait_if_needed()
                
                response = self.model.generate_content(prompt)
                result = response.text
                return result
                
            except Exception as e:
                if attempt == max_retries:
                    # Last attempt failed, re-raise the exception
                    raise e
                
                # Calculate delay with exponential backoff
                delay = Config.LLM_RETRY_DELAY * (2 ** attempt)
                print(f"⚠️  LLM call failed (attempt {attempt + 1}/{max_retries + 1}): {str(e)}")
                print(f"⏱️  Retrying in {delay:.1f}s...")
                await asyncio.sleep(delay)
        
        # This should never be reached, but just in case
        raise Exception("LLM call failed after all retry attempts")

    def _prepare_analysis_data(self, endpoint_data: Dict[str, Any]) -> Dict[str, Any]:
        """Prepare endpoint data for LLM analysis."""
        return {
            'path': endpoint_data.get('path', ''),
            'method': endpoint_data.get('method', 'GET'),
            'methods': endpoint_data.get('methods', ['GET']),
            'status_code': endpoint_data.get('status_code', 200),
            'status_codes': endpoint_data.get('status_codes', {}),
            'response_time': endpoint_data.get('response_time', 0),
            'response_size': endpoint_data.get('response_size', 0),
            'headers': endpoint_data.get('headers', {}),
            'response_body': endpoint_data.get('response_body', ''),
            'request_body': endpoint_data.get('request_body', '')
        }
    
    def _create_fallback_endpoint(self, endpoint_data: Dict[str, Any], error: str) -> Dict[str, Any]:
        """Create a fallback endpoint when analysis fails."""
        # Use safety functions for consistency
        def ensure_list(value, default=[]):
            try:
                if isinstance(value, list):
                    return value
                elif isinstance(value, str):
                    if value.lower() in ['none', 'null', '{}', '[]', '']:
                        return []
                    elif ',' in value:
                        return [item.strip().strip('"\'') for item in value.split(',') if item.strip()]
                    else:
                        return [value.strip().strip('"\'')] if value.strip() else []
                else:
                    return default
            except Exception:
                return default
        
        def ensure_string(value, default=""):
            try:
                if isinstance(value, str):
                    return value
                elif value is None:
                    return default
                else:
                    return str(value)
            except Exception:
                return default
        
        # Create fallback endpoint with the same structure as successful analysis
        fallback_endpoint = {
            "id": f"EP{len(endpoint_data.get('id', '001') or '001'):03d}",
            "path": ensure_string(endpoint_data.get('path', ''), ''),
            "methods": ensure_list(endpoint_data.get('methods', []), []),
            "discovery_method": "llm_consolidated_analysis_fallback",
            "discovery_timestamp": datetime.now(timezone.utc).isoformat(),
            
            # 1. Basic Analysis
            "basic_analysis": {
                "endpoint_type": "unknown",
                "business_function": "unknown",
                "data_sensitivity": "unknown",
                "description": f"Discovered endpoint (analysis failed: {error})"
            },
            
            # 2. Risk Assessment
            "risk_assessment": {
                "risk_level": "medium",
                "risk_factors": ["analysis_error"],
                "vulnerability_types": [],
                "attack_vectors": [],
                "mitigation_suggestions": []
            },
            
            # 3. Authentication Analysis
            "authentication_analysis": {
                "authentication_required": False,
                "authentication_type": "none",
                "session_management": "unknown",
                "authorization_levels": []
            },
            
            # 4. Parameter Analysis
            "parameter_analysis": {
                "body_parameters": [],
                "path_parameters": [],
                "query_parameters": [],
                "input_validation": "unknown",
                "injection_risks": []
            },
            
            # 5. Response Analysis
            "response_analysis": {
                "response_types": ["application/json"],
                "data_exposure": "unknown",
                "sensitive_data": [],
                "error_handling": "unknown",
                "rate_limiting": "unknown"
            },
            
            # 6. API Structure Analysis
            "api_structure_analysis": {
                "base_paths": [],
                "versions": [],
                "common_patterns": [],
                "architecture_type": "unknown",
                "endpoint_categories": [],
                "versioning_strategy": "unknown",
                "api_standards": [],
                "resource_patterns": [],
                "security_patterns": []
            },
            
            # LLM Analysis Metadata
            "llm_analysis_metadata": {
                "analysis_method": "fallback_analysis",
                "llm_calls_made": 0,
                "analysis_types_included": [
                    "basic_analysis",
                    "risk_assessment", 
                    "authentication_analysis",
                    "parameter_analysis",
                    "response_analysis",
                    "api_structure_analysis"
                ],
                "efficiency": "fallback_mode",
                "error": error
            }
        }
        
        return fallback_endpoint
    
    def _test_llm_connection(self):
        """Test LLM connection and basic functionality."""
        try:
            # Simple test prompt
            test_prompt = "Respond with only: 'OK'"
            response = self.model.generate_content(test_prompt)
            if response and response.text:
                return True
            return False
        except Exception as e:
            print(f"❌ LLM connection test failed: {e}")
            return False
    
    def get_available_models(self) -> List[str]:
        """Get list of available models."""
        try:
            # For Google Generative AI, we can return the current model
            return [self.model_name]
        except Exception as e:
            print(f"❌ Error getting available models: {e}")
            return []
    
    def _extract_body_parameters(self, endpoint_data: Dict[str, Any], llm_params: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Extract body parameters from request body or use LLM analysis if available."""
        if llm_params:
            return llm_params
        
        # Extract from request body if available
        request_body = endpoint_data.get('request_body', '')
        if not request_body:
            return []
        
        try:
            # Try to parse JSON request body
            if isinstance(request_body, str):
                body_data = json.loads(request_body)
            else:
                body_data = request_body
            
            # Extract parameters from JSON structure
            params = []
            for key, value in body_data.items():
                param_type = type(value).__name__
                param_info = {
                    "name": key,
                    "type": param_type,
                    "required": True,  # Assume required if present in example
                    "validation": self._infer_validation(key, value),
                    "description": f"Parameter: {key}"
                }
                params.append(param_info)
            
            return params
            
        except (json.JSONDecodeError, TypeError):
            # If not JSON, try to extract from string
            return [{
                "name": "request_body",
                "type": "string",
                "required": True,
                "validation": "unknown",
                "description": "Raw request body content"
            }]
    
    def _extract_path_parameters(self, endpoint_data: Dict[str, Any], llm_params: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Extract path parameters from endpoint path or use LLM analysis if available."""
        if llm_params:
            return llm_params
        
        # Extract from path if it contains parameters
        path = endpoint_data.get('path', '')
        params = []
        
        # Look for path parameters like {id}, {username}, etc.
        import re
        path_params = re.findall(r'\{([^}]+)\}', path)
        
        for param_name in path_params:
            param_info = {
                "name": param_name,
                "type": "string",  # Path parameters are typically strings
                "required": True,   # Path parameters are always required
                "validation": "path_parameter",
                "description": f"Path parameter: {param_name}"
            }
            params.append(param_info)
        
        return params
    
    def _infer_validation(self, param_name: str, value: Any) -> str:
        """Infer validation type based on parameter name and value."""
        param_name_lower = param_name.lower()
        
        # Common validation patterns
        if 'email' in param_name_lower:
            return 'email'
        elif 'password' in param_name_lower:
            return 'password'
        elif 'id' in param_name_lower and isinstance(value, int):
            return 'integer'
        elif 'id' in param_name_lower:
            return 'uuid'
        elif 'date' in param_name_lower or 'time' in param_name_lower:
            return 'datetime'
        elif isinstance(value, bool):
            return 'boolean'
        elif isinstance(value, int):
            return 'integer'
        elif isinstance(value, float):
            return 'float'
        else:
            return 'string'
