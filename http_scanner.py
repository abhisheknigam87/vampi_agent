"""
HTTP Scanner module for the API Discovery Agent.
Handles endpoint discovery, HTTP method testing, and response analysis.
"""

import asyncio
import aiohttp
import time
from typing import List, Dict, Optional, Tuple, Set
from urllib.parse import urljoin, urlparse
import json
import re
from dataclasses import dataclass

from config import Config
from models import HTTPMethod, EndpointResponse, EndpointParameters

@dataclass
class ScanResult:
    """Result of scanning a single endpoint."""
    path: str
    method: str
    status_code: int
    response_headers: Dict[str, str]
    response_body: str
    response_time: float
    error: Optional[str] = None

class HTTPScanner:
    """HTTP Scanner for discovering and analyzing API endpoints."""
    
    def __init__(self):
        self.base_url = Config.VAMPI_BASE_URL
        self.timeout = aiohttp.ClientTimeout(total=Config.VAMPI_TIMEOUT)
        self.session: Optional[aiohttp.ClientSession] = None
        self.discovered_endpoints: Set[str] = set()
        self.scan_results: List[ScanResult] = []
        self.request_count = 0
        self.start_time = None
        self.security_context_paths: Set[str] = set()
        
    async def _ensure_session(self):
        """Ensure the session is initialized."""
        if self.session is None:
            self.session = aiohttp.ClientSession(timeout=self.timeout)
            self.start_time = time.time()
        
    async def __aenter__(self):
        """Async context manager entry."""
        self.session = aiohttp.ClientSession(timeout=self.timeout)
        self.start_time = time.time()
        return self
        
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.cleanup()
        
    async def cleanup(self):
        """Clean up resources."""
        if self.session:
            await self.session.close()
            self.session = None
    
    async def _rate_limit(self):
        """Implement optimized rate limiting to avoid overwhelming the target."""
        self.request_count += 1
        
        # Simplified rate limiting - just a small delay between requests
        if Config.DISCOVERY_DELAY > 0:
            await asyncio.sleep(Config.DISCOVERY_DELAY)
    
    async def test_endpoint(self, path: str, method: str = "GET") -> Optional[ScanResult]:
        """Test a single endpoint and return the result."""
        await self._ensure_session()
        
        if not self.session:
            return None
            
        url = f"{Config.VAMPI_BASE_URL.rstrip('/')}{path}"
        
        # Rate limiting
        await self._rate_limit()
        
        try:
            start_time = time.time()
            
            # Try different headers to see if they affect the response
            headers = {
                "User-Agent": "API-Discovery-Agent/1.0",
                "Accept": "application/json, text/html, */*",
                "Accept-Language": "en-US,en;q=0.9",
                "Cache-Control": "no-cache"
            }
            
            async with self.session.request(method, url, headers=headers) as response:
                response_time = time.time() - start_time
                
                try:
                    response_body = await response.text()
                except:
                    response_body = ""
                
                scan_result = ScanResult(
                    path=path,
                    method=method,
                    status_code=response.status,
                    response_headers=dict(response.headers),
                    response_body=response_body,
                    response_time=response_time
                )
                    
                self.scan_results.append(scan_result)
                return scan_result
                    
        except asyncio.TimeoutError:
            # Retry with shorter timeout using existing session
            try:
                if self.session:
                    start_time = time.time()
                    timeout = aiohttp.ClientTimeout(total=5)
                    async with self.session.request(method, url, headers=headers, timeout=timeout) as response:
                        response_time = time.time() - start_time
                        
                        try:
                            response_body = await response.text()
                        except:
                            response_body = ""
                        
                        scan_result = ScanResult(
                            path=path,
                            method=method,
                            status_code=response.status,
                            response_headers=dict(response.headers),
                            response_body=response_body,
                            response_time=response_time
                        )
                        
                        self.scan_results.append(scan_result)
                        return scan_result
            except Exception as e:
                pass  # Fall through to error handling below
                
            # If retry failed or no session, create error result
            scan_result = ScanResult(
                path=path,
                method=method,
                status_code=0,
                response_headers={},
                response_body="",
                response_time=0,
                error=f"Timeout retry failed: {str(e)}"
            )
            self.scan_results.append(scan_result)
            return scan_result
                
        except Exception as e:
            scan_result = ScanResult(
                path=path,
                method=method,
                status_code=0,
                response_headers={},
                response_body="",
                response_time=0,
                error=str(e)
            )
            self.scan_results.append(scan_result)
            return scan_result
    
    async def discover_endpoints(self) -> List[str]:
        """Discover potential API endpoints using comprehensive techniques."""
        discovered_paths = set()
        
        print("🔍 Starting comprehensive API endpoint discovery...")
        
        # 1. Test essential paths first (most likely to exist)
        print("🔍 Testing essential API paths...")
        essential_paths = ["/", "/api", "/v1", "/v2", "/docs", "/swagger", "/openapi", "/health", "/status"]
        for path in essential_paths:
            result = await self.test_endpoint(path)
            if result and result.status_code < 400:
                discovered_paths.add(path)
                print(f"   ✅ Found: {path}")
        
        # 2. Test common API paths
        print("🔍 Testing common API paths...")
        common_paths = ["/users", "/books", "/admin", "/auth", "/login", "/register", "/profile", "/settings"]
        for path in common_paths:
            result = await self.test_endpoint(path)
            if result and result.status_code < 400:
                discovered_paths.add(path)
                print(f"   ✅ Found: {path}")
        
        # 3. Test API documentation endpoints
        print("🔍 Testing API documentation endpoints...")
        discovered_paths.update(await self._test_documentation_endpoints())
        
        # 4. Test discovery patterns
        print("🔍 Testing discovery patterns...")
        discovered_paths.update(await self._test_discovery_patterns())
        
        # 5. Test quick patterns
        print("🔍 Testing quick discovery patterns...")
        discovered_paths.update(await self._test_quick_patterns())
        
        # 6. Analyze responses for additional endpoints
        print("🔍 Extracting endpoints from responses...")
        additional_paths = await self._extract_paths_from_responses()
        discovered_paths.update(additional_paths)
        
        # 7. Test discovered paths with different HTTP methods
        print("🔍 Testing HTTP methods on discovered endpoints...")
        expanded_paths = await self._expand_paths_with_methods(discovered_paths)
        discovered_paths.update(expanded_paths)
        
        # 8. Test versioning patterns
        print("🔍 Testing versioning patterns...")
        discovered_paths.update(await self._test_versioning_patterns())
        
        # 9. Brute force path enumeration (limited scope)
        print("🔍 Performing targeted path enumeration...")
        discovered_paths.update(await self._brute_force_paths())
        
        # 10. Smart pattern learning and expansion
        print("🔍 Learning from responses and expanding patterns...")
        discovered_paths.update(await self._smart_pattern_expansion(discovered_paths))
        
        # 11. Security context analysis
        print("🔍 Performing security context analysis...")
        security_paths = await self._security_context_analysis(discovered_paths)
        discovered_paths.update(security_paths)
        # Store security context paths for reporting
        self.security_context_paths = security_paths
        
        print(f"🚀 Comprehensive discovery completed: {len(discovered_paths)} endpoints found")
        return list(discovered_paths)
    
    def _deduplicate_scan_results(self, scan_results: List[ScanResult]) -> List[ScanResult]:
        """Remove duplicate scan results based on path and method combination."""
        seen = set()
        deduplicated = []
        
        for result in scan_results:
            key = (result.path, result.method)
            if key not in seen:
                seen.add(key)
                deduplicated.append(result)
        
        return deduplicated

    def _is_method_supported(self, status_code: int, response_body: str, method: str, path: str = "") -> bool:
        """
        Determine if an HTTP method is actually supported by the endpoint.
        
        A method is considered supported if:
        - Status code is 2xx (success) or 3xx (redirection) AND method is appropriate for endpoint
        - Status code is 400 Bad Request (endpoint exists, method valid, but request malformed)
        - Status code is 401 Unauthorized (endpoint exists, method valid, auth required)
        - Status code is 403 Forbidden (endpoint exists, method valid, access denied)
        
        A method is NOT supported if:
        - Status code is 404 Not Found (endpoint doesn't exist)
        - Status code is 405 Method Not Allowed (method not supported)
        - Status code is 501 Not Implemented (method not implemented)
        - Status code is 0 (connection/timeout error)
        - Status code is 5xx server error (server issues, not method support)
        - Method is inappropriate for the endpoint type (e.g., DELETE on login endpoint)
        - Endpoint is clearly invalid or suspicious
        """
        # Connection errors or timeouts
        if status_code == 0:
            return False
        
        # Check if this is a clearly invalid endpoint
        if path and self._is_clearly_invalid_endpoint(path):
            return False
        
        # CRITICAL: For auth endpoints, ALWAYS validate method appropriateness regardless of status code
        # This prevents VAmPI-style applications from returning 2xx for inappropriate methods
        if path and self._is_auth_endpoint(path):
            if not self._is_method_expected_for_endpoint(path, method):
                # Auth endpoints should NEVER support non-POST methods, even if they return 2xx
                if Config.DEBUG_METHOD_VALIDATION:
                    print(f"🚫 AUTH ENDPOINT VALIDATION: {method} {path} returned {status_code} but method is inappropriate for auth endpoint")
                return False
            
        # 2xx and 3xx responses - check if method is appropriate for endpoint
        if 200 <= status_code < 400:
            # Even for successful responses, validate that the method makes sense for this endpoint
            if path and not self._is_method_expected_for_endpoint(path, method):
                # This method is not expected for this endpoint type, even if it returns 2xx
                if Config.DEBUG_METHOD_VALIDATION:
                    print(f"🚫 METHOD VALIDATION: {method} {path} returned {status_code} but method is inappropriate for endpoint type")
                return False
            return True
            
        # 4xx client errors - be more selective about what counts as "supported"
        if 400 <= status_code < 500:
            if status_code == 401:  # Unauthorized - endpoint exists, method valid, auth required
                # 401 means the endpoint exists and supports the method, but requires authentication
                # BUT: We need additional validation to prevent false positives
                return self._validate_401_method_support(response_body, method, path)
            if status_code == 403:  # Forbidden - endpoint exists, method valid, access denied
                return True
            if status_code == 400:  # Bad Request - endpoint exists and supports method, but request is malformed
                # This usually means missing required fields, invalid format, etc.
                # The method IS supported, the request just needs to be formatted correctly
                # BUT: We need additional validation to prevent false positives
                return self._validate_400_method_support(response_body, method, path)
            if status_code == 404:  # Not Found - could be endpoint doesn't exist OR requires parameters
                # For 404 responses, we need to be more intelligent about interpretation
                # Instead of hardcoding endpoint definitions, analyze the response context
                
                if Config.METHOD_VALIDATION_ALLOW_PARAMETERIZED_404 and self._is_parameterized_endpoint(path):
                    # Parameterized endpoints often return 404 when no parameter is provided
                    # This doesn't necessarily mean the method is not supported
                    # BUT: We need additional validation to prevent false positives
                    return self._validate_404_parameterized_endpoint(method, path)
                
                # For non-parameterized endpoints, 404 is ambiguous:
                # - Could mean method is supported but needs data/parameters
                # - Could mean method is not supported
                # 
                # Use a conservative approach: only mark as supported if:
                # 1. It's a clearly legitimate endpoint pattern
                # 2. The method makes sense for the endpoint type (e.g., GET on resource endpoints)
                # 3. We have additional context suggesting support
                
                if self._is_legitimate_endpoint(path):
                    # For legitimate endpoints, be more permissive but still conservative
                    # Only allow methods that typically work with that endpoint type
                    if method in ['GET'] and not self._is_auth_endpoint(path):
                        # GET on resource endpoints is commonly supported
                        return True
                    elif method in ['POST'] and self._is_auth_endpoint(path):
                        # POST on auth endpoints is commonly supported
                        return True
                    # For other methods, be conservative and assume not supported
                    return False
                
                # For endpoints that aren't clearly legitimate, assume method not supported
                return False
            # 405 Method Not Allowed - method not supported
            # 501 Not Implemented - method not implemented
            return False
            
        # 5xx server errors - do NOT count as supported methods
        # These indicate server issues, not method support
        return False
    
    def _validate_401_method_support(self, response_body: str, method: str, path: str) -> bool:
        """
        Enhanced validation for 401 responses to prevent false positives.
        Determines if 401 really means the method is supported.
        """
        # For VAmPI and similar applications, 401 often means the endpoint exists
        # and supports the method, but requires authentication
        
        # First check: if this is a clearly legitimate endpoint, be more permissive
        if Config.METHOD_VALIDATION_PERMISSIVE_LEGITIMATE and self._is_legitimate_endpoint(path):
            # For legitimate endpoints, 401 usually means method is supported
            # but authentication is required
            return True
        
        # For other endpoints, use stricter validation
        if Config.METHOD_VALIDATION_REQUIRE_RESPONSE_BODY and (not response_body or len(response_body.strip()) < 10):
            return False
            
        response_lower = response_body.lower()
        
        # Look for patterns that indicate the method is truly supported
        supported_patterns = [
            'unauthorized', 'authentication required', 'login required',
            'invalid credentials', 'missing token', 'invalid token',
            'expired token', 'access denied', 'please authenticate',
            'authentication failed', 'invalid api key'
        ]
        
        # Look for patterns that suggest the method is NOT supported
        unsupported_patterns = [
            'method not allowed', 'not implemented', 'unsupported method',
            'invalid method', 'method not supported', 'http method not allowed'
        ]
        
        # If we see unsupported method patterns, return False
        if any(pattern in response_lower for pattern in unsupported_patterns):
            return False
            
        # If we see auth-related patterns, the method is likely supported
        if any(pattern in response_lower for pattern in supported_patterns):
            # Additional check: ensure the method makes sense for this endpoint type
            if path and not self._is_method_expected_for_endpoint(path, method):
                return False
            return True
            
        # Default: if we can't determine, be conservative and assume NOT supported
        return False
    
    def _validate_400_method_support(self, response_body: str, method: str, path: str) -> bool:
        """
        Enhanced validation for 400 responses to prevent false positives.
        Determines if 400 really means the method is supported.
        """
        # For VAmPI and similar applications, 400 often means the endpoint exists
        # and supports the method, but the request is malformed (missing fields, etc.)
        
        # First check: if this is a clearly legitimate endpoint, be more permissive
        if Config.METHOD_VALIDATION_PERMISSIVE_LEGITIMATE and self._is_legitimate_endpoint(path):
            # For legitimate endpoints, 400 usually means method is supported
            # but request needs proper formatting (missing required fields, etc.)
            return True
        
        # For other endpoints, use stricter validation
        if Config.METHOD_VALIDATION_REQUIRE_RESPONSE_BODY and (not response_body or len(response_body.strip()) < 10):
            return False
            
        response_lower = response_body.lower()
        
        # Look for patterns that indicate the method is truly supported
        supported_patterns = [
            'bad request', 'invalid request', 'missing required field',
            'validation failed', 'invalid format', 'missing parameter',
            'required field', 'invalid input', 'malformed request'
        ]
        
        # Look for patterns that suggest the method is NOT supported
        unsupported_patterns = [
            'method not allowed', 'not implemented', 'unsupported method',
            'invalid method', 'method not supported', 'http method not allowed'
        ]
        
        # If we see unsupported method patterns, return False
        if any(pattern in response_lower for pattern in unsupported_patterns):
            return False
            
        # If we see request validation patterns, the method is likely supported
        if any(pattern in response_lower for pattern in supported_patterns):
            # Additional check: ensure the method makes sense for this endpoint type
            if path and not self._is_method_expected_for_endpoint(path, method):
                return False
            return True
            
        # Default: if we can't determine, be conservative and assume NOT supported
        return False
    
    def _validate_404_parameterized_endpoint(self, method: str, path: str) -> bool:
        """
        Enhanced validation for 404 responses on parameterized endpoints.
        Determines if 404 really means the method is supported.
        """
        # Only allow this for endpoints that are clearly parameterized
        if not self._is_parameterized_endpoint(path):
            return False
            
        # For legitimate endpoints, be more permissive
        if Config.METHOD_VALIDATION_PERMISSIVE_LEGITIMATE and self._is_legitimate_endpoint(path):
            # Additional validation: check if the method makes sense for this endpoint type
            if not self._is_method_expected_for_endpoint(path, method):
                return False
            return True
            
        # For other parameterized endpoints, be more conservative
        # Additional validation: check if the method makes sense for this endpoint type
        if not self._is_method_expected_for_endpoint(path, method):
            return False
            
        # Only allow common methods that typically work with parameters
        if method not in ['GET', 'PUT', 'DELETE']:
            return False
            
        return True
    
    def _is_clearly_invalid_endpoint(self, path: str) -> bool:
        """
        Detect clearly invalid endpoints that should never be considered supported.
        This prevents false positives from random paths or test endpoints.
        """
        if not path:
            return True
            
        path_lower = path.lower()
        
        # Clearly invalid patterns
        invalid_patterns = [
            '/test', '/demo', '/example', '/sample', '/dummy', '/fake',
            '/invalid', '/error', '/debug', '/temp', '/tmp', '/temp',
            '/admin/admin', '/user/user', '/book/book',  # Redundant patterns
            '/api/api', '/v1/v1', '/v2/v2'  # Redundant versioning
        ]
        
        # Check for invalid patterns
        for pattern in invalid_patterns:
            if pattern in path_lower:
                return True
        
        # Check for excessive path depth (configurable)
        if path.count('/') > Config.METHOD_VALIDATION_MAX_PATH_DEPTH:
            return True
            
        # Check for suspicious character patterns
        suspicious_patterns = [
            '..', '//', '\\\\', '&&', '||', ';;', '::', '**', '??'
        ]
        
        for pattern in suspicious_patterns:
            if pattern in path:
                return True
                
        return False
    
    def _is_legitimate_endpoint(self, path: str) -> bool:
        """
        Check if an endpoint is clearly legitimate and should be treated more permissively.
        This helps identify endpoints that are part of the expected API structure.
        """
        if not path:
            return False
            
        path_lower = path.lower()
        
        # Generic legitimate API patterns (not hardcoded to specific applications)
        legitimate_patterns = [
            # Common API patterns
            '/api', '/api/v1', '/api/v2', '/v1', '/v2',
            '/openapi', '/openapi.json', '/openapi.yaml',
            '/swagger', '/swagger.json', '/docs',
            
            # Common resource patterns
            '/users', '/books', '/admin', '/auth', '/login',
            '/register', '/profile', '/settings', '/data'
        ]
        
        # Check for legitimate patterns
        for pattern in legitimate_patterns:
            if pattern in path_lower:
                return True
        
        # Check for parameterized versions of legitimate endpoints
        if self._is_parameterized_endpoint(path):
            # Extract base path without parameters
            base_path = self._extract_base_path(path)
            # Check if base path follows common API patterns
            if any(pattern in base_path for pattern in ['/users', '/books', '/admin', '/auth']):
                return True
        
        return False
    
    def _extract_base_path(self, path: str) -> str:
        """
        Extract the base path from a parameterized endpoint.
        e.g., /users/v1/{user_id}/email -> /users/v1
        """
        if not path:
            return ""
        
        # Remove parameter parts
        import re
        # Remove OpenAPI-style parameters {param}
        base_path = re.sub(r'\{[^}]+\}', '', path)
        # Remove bracket-style parameters [param]  
        base_path = re.sub(r'\[[^\]]+\]', '', base_path)
        # Remove colon-style parameters :param
        base_path = re.sub(r':[^/]+', '', base_path)
        # Remove wildcard parameters
        base_path = re.sub(r'\*', '', base_path)
        
        # Clean up any double slashes and trailing slashes
        base_path = re.sub(r'//+', '/', base_path)
        base_path = base_path.rstrip('/')
        
        return base_path
    
    def _is_auth_endpoint(self, path: str) -> bool:
        """
        Determine if an endpoint is likely an authentication endpoint.
        Auth endpoints typically only support POST method.
        
        This is critical for preventing VAmPI-style applications from returning
        2xx responses for inappropriate methods on auth endpoints.
        """
        path_lower = path.lower()
        
        # Primary auth patterns - these are definitely auth endpoints
        primary_auth_patterns = [
            'login', 'register', 'auth', 'signin', 'signup', 'signout',
            'logout', 'token', 'refresh', 'password', 'reset', 'verify',
            'authenticate', 'authorize', 'session'
        ]
        
        # Check for primary auth patterns first
        if any(pattern in path_lower for pattern in primary_auth_patterns):
            return True
        
        # Secondary patterns - only if they appear to be standalone auth endpoints
        # Avoid matching general resource endpoints like /users, /admin, etc.
        secondary_auth_patterns = [
            'vampi', 'vulnerable', 'test', 'demo'
        ]
        
        # For secondary patterns, check if they're standalone or part of a resource path
        for pattern in secondary_auth_patterns:
            if pattern in path_lower:
                # Only consider it an auth endpoint if it's not clearly a resource endpoint
                if not any(resource in path_lower for resource in ['user', 'admin', 'root', 'book', 'order', 'product']):
                    return True
        
        return False
    
    def _get_expected_methods_for_endpoint(self, path: str) -> List[str]:
        """
        Get the expected HTTP methods for a given endpoint based on its path.
        This helps validate method support more accurately.
        """
        if self._is_auth_endpoint(path):
            # Auth endpoints typically only support POST
            return ['POST']
        
        # For other endpoints, assume they support common methods
        return ['GET', 'POST', 'PUT', 'DELETE']
    
    def _is_parameterized_endpoint(self, path: str) -> bool:
        """Check if an endpoint requires parameters (e.g., /users/v1/{user_id})."""
        if not path:
            return False
            
        # Check for common parameter patterns
        parameter_patterns = [
            '{', '}',  # OpenAPI-style parameters
            '[', ']',  # Some APIs use brackets
            ':',        # Some APIs use colons
            '*',        # Wildcard patterns
        ]
        
        # Check if path contains parameter indicators
        for pattern in parameter_patterns:
            if pattern in path:
                return True
                
        # Check for common parameterized endpoint patterns
        parameterized_patterns = [
            '/{', '/{id}', '/{user_id}', '/{book_title}', '/{username}',
            '/[', '/[id]', '/[user_id]', '/[book_title]', '/[username]',
            '/:', '/:id', '/:user_id', '/:book_title', '/:username',
        ]
        
        for pattern in parameterized_patterns:
            if pattern in path:
                return True
                
        return False
    
    def _is_method_expected_for_endpoint(self, path: str, method: str) -> bool:
        """
        Check if a method is expected to be supported for a given endpoint.
        """
        expected_methods = self._get_expected_methods_for_endpoint(path)
        return method in expected_methods
    
    def debug_response_analysis(self, path: str, method: str, status_code: int, response_body: str):
        """
        Debug method to analyze why a response was classified as supported or not.
        This helps troubleshoot method validation issues.
        """
        print(f"🔍 DEBUG: Analyzing {method} {path} (status: {status_code})")
        print(f"   Response body preview: {response_body[:200]}{'...' if len(response_body) > 200 else ''}")
        
        # Check if this is an auth endpoint
        is_auth = self._is_auth_endpoint(path)
        if is_auth:
            print(f"   🔐 AUTH ENDPOINT DETECTED: {path}")
            expected_methods = self._get_expected_methods_for_endpoint(path)
            print(f"   📋 Expected methods for auth endpoint: {expected_methods}")
            if method not in expected_methods:
                print(f"   🚫 {method} method is NOT appropriate for auth endpoint {path}")
        
        if status_code == 401:
            print(f"   🔐 401 Analysis: Method SUPPORTED (endpoint exists, method valid, auth required)")
            
            # Show the reasoning
            if not response_body or len(response_body.strip()) < 10:
                print(f"   📝 Reason: Empty/short response body - likely generic 401")
            else:
                response_lower = response_body.lower()
                
                # Check auth patterns
                auth_patterns = ['unauthorized', 'authentication required', 'login required', 
                               'invalid credentials', 'missing token', 'invalid token', 
                               'expired token', 'access denied']
                found_auth_patterns = [p for p in auth_patterns if p in response_lower]
                if found_auth_patterns:
                    print(f"   ✅ Found auth patterns: {found_auth_patterns}")
                
                # Check unsupported patterns
                unsupported_patterns = ['method not allowed', 'not implemented', 
                                      'unsupported method', 'invalid method']
                found_unsupported_patterns = [p for p in unsupported_patterns if p in response_lower]
                if found_unsupported_patterns:
                    print(f"   ❌ Found unsupported patterns: {found_unsupported_patterns}")
                
                # Check for login/register specific logic
                if method in ['GET', 'PUT', 'DELETE'] and any(p in response_lower for p in ['login', 'register', 'auth']):
                    print(f"   🚫 Auth endpoint with non-POST method - likely not supported")
        
        print()  # Empty line for readability

    async def scan_endpoints(self, discovered_paths: List[str]) -> List[ScanResult]:
        """Scan discovered endpoints and return detailed scan results."""
        scan_results = []
        
        print(f"🔍 Scanning {len(discovered_paths)} discovered endpoints...")
        
        for path in discovered_paths:
            try:
                print(f"🔍 Testing endpoint: {path}")
                
                # Test with GET method first
                result = await self.test_endpoint(path, "GET")
                if result and self._is_method_supported(result.status_code, result.response_body, "GET", path):
                    scan_results.append(result)
                    print(f"   ✅ GET supported (status: {result.status_code})")
                else:
                    print(f"   ❌ GET not supported (status: {result.status_code if result else 'error'})")
                    # Debug analysis for 401 responses
                    if result and result.status_code == 401:
                        if Config.DEBUG_METHOD_VALIDATION:
                            self.debug_response_analysis(path, "GET", result.status_code, result.response_body)
                
                # Test with POST method for all endpoints
                post_result = await self.test_endpoint(path, "POST")
                if post_result and self._is_method_supported(post_result.status_code, post_result.response_body, "POST", path):
                    scan_results.append(post_result)
                    print(f"   ✅ POST supported (status: {post_result.status_code})")
                else:
                    print(f"   ❌ POST not supported (status: {post_result.status_code if post_result else 'error'})")
                    # Debug analysis for 401 responses
                    if post_result and post_result.status_code == 401:
                        if Config.DEBUG_METHOD_VALIDATION:
                            self.debug_response_analysis(path, "POST", post_result.status_code, post_result.response_body)
                
                # Test with PUT method for all endpoints
                put_result = await self.test_endpoint(path, "PUT")
                if put_result and self._is_method_supported(put_result.status_code, put_result.response_body, "PUT", path):
                    scan_results.append(put_result)
                    print(f"   ✅ PUT supported (status: {put_result.status_code})")
                else:
                    print(f"   ❌ PUT not supported (status: {put_result.status_code if put_result else 'error'})")
                    # Debug analysis for 401 responses
                    if put_result and put_result.status_code == 401:
                        if Config.DEBUG_METHOD_VALIDATION:
                            self.debug_response_analysis(path, "PUT", put_result.status_code, put_result.response_body)
                
                # Test with DELETE method for all endpoints
                delete_result = await self.test_endpoint(path, "DELETE")
                if delete_result and self._is_method_supported(delete_result.status_code, delete_result.response_body, "DELETE", path):
                    scan_results.append(delete_result)
                    print(f"   ✅ DELETE supported (status: {delete_result.status_code})")
                else:
                    print(f"   ❌ DELETE not supported (status: {delete_result.status_code if delete_result else 'error'})")
                    # Debug analysis for 401 responses
                    if delete_result and delete_result.status_code == 401:
                        if Config.DEBUG_METHOD_VALIDATION:
                            self.debug_response_analysis(path, "DELETE", delete_result.status_code, delete_result.response_body)
                        
            except Exception as e:
                print(f"⚠️  Error scanning endpoint {path}: {str(e)}")
                # Create error result
                error_result = ScanResult(
                    path=path,
                    method="GET",
                    status_code=0,
                    response_headers={},
                    response_body="",
                    response_time=0.0,
                    error=str(e)
                )
                scan_results.append(error_result)
        
        # Deduplicate results to ensure unique endpoint-method combinations
        original_count = len(scan_results)
        scan_results = self._deduplicate_scan_results(scan_results)
        deduplicated_count = len(scan_results)
        
        if original_count != deduplicated_count:
            print(f"🔄 Deduplicated scan results: {original_count} -> {deduplicated_count} unique endpoint-method combinations")
        
        # Only show supported endpoints - no need to display filtered count
        
        print(f"✅ Completed scanning {len(scan_results)} unique endpoint-method combinations")
        return scan_results
    
    async def _test_discovery_patterns(self) -> Set[str]:
        """Test various discovery patterns to find hidden endpoints."""
        found_paths = set()
        
        # Test numeric ID patterns
        for pattern in Config.DISCOVERY_PATTERNS.get("numeric_ids", []):
            for test_id in [1, 2, 3, 10, 100]:  # Test common IDs
                test_path = pattern.replace("{id}", str(test_id))
                result = await self.test_endpoint(test_path)
                if result and result.status_code < 400:
                    found_paths.add(test_path)
                    print(f"   ✅ Found numeric pattern: {test_path}")
        
        # Test specific patterns for common endpoints
        specific_patterns = [
            "/users/1", "/users/2", "/users/10",  # Test user ID endpoints
            "/books/test", "/books/sample", "/books/demo"  # Test book title endpoints
        ]
        
        for pattern in specific_patterns:
            result = await self.test_endpoint(pattern)
            if result and result.status_code < 400:
                found_paths.add(pattern)
                print(f"   ✅ Found specific pattern: {pattern}")
        
        # Test string parameter patterns
        for pattern in Config.DISCOVERY_PATTERNS.get("string_params", []):
            for test_value in ["test", "admin", "user", "demo"]:
                test_path = pattern.replace("{username}", test_value).replace("{name}", test_value).replace("{type}", test_value)
                result = await self.test_endpoint(test_path)
                if result and result.status_code < 400:
                    found_paths.add(test_path)
                    print(f"   ✅ Found string pattern: {test_path}")
        
        # Test nested resource patterns
        for pattern in Config.DISCOVERY_PATTERNS.get("nested_resources", []):
            for test_id in [1, 2]:
                test_path = pattern.replace("{id}", str(test_id))
                result = await self.test_endpoint(test_path)
                if result and result.status_code < 400:
                    found_paths.add(test_path)
                    print(f"   ✅ Found nested pattern: {test_path}")
        
        # Test version patterns
        for pattern in Config.DISCOVERY_PATTERNS.get("version_patterns", []):
            result = await self.test_endpoint(pattern)
            if result and result.status_code < 400:
                found_paths.add(pattern)
                print(f"   ✅ Found version pattern: {pattern}")
        
        return found_paths
    
    async def _test_quick_patterns(self) -> Set[str]:
        """Test a limited set of discovery patterns for fast discovery."""
        discovered_paths = set()
        
        # Test only the most common resource patterns (reduced list)
        resource_patterns = [
            "/users", "/books", "/admin", "/health",
            "/api", "/v1", "/v2",  # Common API patterns
            "/login", "/register", "/auth"  # Common auth endpoints
        ]
        
        for pattern in resource_patterns:
            result = await self.test_endpoint(pattern)
            if result and result.status_code < 400:
                discovered_paths.add(pattern)
                print(f"   ✅ Found: {pattern}")
        
        return discovered_paths
    
    async def _test_query_param_variations(self) -> Set[str]:
        """Test endpoints with various query parameters."""
        found_paths = set()
        
        # Test discovered base paths with query parameters
        base_paths = ["/users", "/books", "/api", "/v1"]
        
        for base_path in base_paths:
            # Test with common query parameters
            for param in Config.COMMON_QUERY_PARAMS:
                for value in ["1", "10", "test", "admin"]:
                    test_path = f"{base_path}?{param}={value}"
                    result = await self.test_endpoint(test_path)
                    if result and result.status_code < 400:
                        found_paths.add(test_path)
                        print(f"   ✅ Found query param: {test_path}")
            
            # Test pagination patterns
            pagination_params = ["page=1&limit=10", "offset=0&count=20", "start=0&size=15"]
            for pagination in pagination_params:
                test_path = f"{base_path}?{pagination}"
                result = await self.test_endpoint(test_path)
                if result and result.status_code < 400:
                    found_paths.add(test_path)
                    print(f"   ✅ Found pagination: {test_path}")
        
        return found_paths
    
    async def _test_documentation_endpoints(self) -> Set[str]:
        """Test common API documentation endpoints that reveal API structure."""
        found_paths = set()
        
        # Common documentation endpoints
        doc_endpoints = [
            "/docs", "/swagger", "/openapi", "/api-docs", "/redoc",
            "/swagger-ui", "/swagger.json", "/openapi.json", "/openapi.yml",
            "/openapi.yaml", "/api.json", "/api.yml", "/api.yaml",
            "/schema", "/schemas", "/spec", "/specs", "/definition",
            "/help", "/reference", "/guide", "/tutorial"
        ]
        
        for endpoint in doc_endpoints:
            result = await self.test_endpoint(endpoint)
            if result and result.status_code < 400:
                found_paths.add(endpoint)
                print(f"   ✅ Found documentation: {endpoint}")
                
                # If we find OpenAPI/Swagger docs, try to extract more endpoints
                if any(keyword in endpoint.lower() for keyword in ["swagger", "openapi", "api"]):
                    additional_paths = await self._extract_paths_from_openapi(result.response_body)
                    found_paths.update(additional_paths)
        
        return found_paths
    
    async def _extract_paths_from_openapi(self, response_body: str) -> Set[str]:
        """Extract API paths from OpenAPI/Swagger documentation."""
        paths = set()
        
        try:
            # Try to parse as JSON first
            if response_body.strip().startswith('{'):
                import json
                data = json.loads(response_body)
                
                # Extract paths from OpenAPI spec
                if 'paths' in data:
                    for path in data['paths'].keys():
                        if self._is_valid_api_path(path):
                            paths.add(path)
                            print(f"      📍 Found in OpenAPI: {path}")
                
                # Extract server URLs
                if 'servers' in data:
                    for server in data['servers']:
                        if 'url' in server:
                            server_url = server['url']
                            if server_url.startswith('/'):
                                paths.add(server_url)
                                print(f"      📍 Found server path: {server_url}")
            
            # Try to parse as YAML if JSON fails
            elif response_body.strip().startswith('---') or 'openapi:' in response_body:
                # Basic YAML parsing for OpenAPI specs
                lines = response_body.split('\n')
                for i, line in enumerate(lines):
                    if line.strip().startswith('/') and ':' in line:
                        path = line.split(':')[0].strip()
                        if self._is_valid_api_path(path):
                            paths.add(path)
                            print(f"      📍 Found in OpenAPI YAML: {path}")
        
        except Exception as e:
            # If parsing fails, try regex extraction
            path_patterns = re.findall(r'["\'](/[^"\']*?)["\']', response_body)
            for pattern in path_patterns:
                if self._is_valid_api_path(pattern):
                    paths.add(pattern)
                    print(f"      📍 Found via regex: {pattern}")
        
        return paths
    
    async def _test_versioning_patterns(self) -> Set[str]:
        """Test common API versioning patterns and subdomain variations."""
        found_paths = set()
        
        # Test different version formats
        version_patterns = [
            "/v1", "/v2", "/v3", "/v1.0", "/v2.0", "/v3.0",
            "/api/v1", "/api/v2", "/api/v3", "/api/v1.0", "/api/v2.0",
            "/v1.1", "/v1.2", "/v2.1", "/v2.2",
            "/beta", "/alpha", "/staging", "/dev", "/test",
            "/latest", "/stable", "/current", "/legacy"
        ]
        
        for pattern in version_patterns:
            result = await self.test_endpoint(pattern)
            if result and result.status_code < 400:
                found_paths.add(pattern)
                print(f"   ✅ Found version pattern: {pattern}")
        
        # Test common API resource variations
        resource_patterns = [
            "/user", "/users", "/user/v1", "/users/v1",
            "/book", "/books", "/book/v1", "/books/v1",
            "/order", "/orders", "/order/v1", "/orders/v1",
            "/product", "/products", "/product/v1", "/products/v1",
            "/customer", "/customers", "/customer/v1", "/customers/v1"
        ]
        
        for pattern in resource_patterns:
            result = await self.test_endpoint(pattern)
            if result and result.status_code < 400:
                found_paths.add(pattern)
                print(f"   ✅ Found resource pattern: {pattern}")
        
        return found_paths
    
    async def _brute_force_paths(self) -> Set[str]:
        """Brute force common path combinations to find hidden endpoints."""
        found_paths = set()
        
        print("   🔍 Testing single path segments...")
        # Test single path segments
        for segment in Config.DISCOVERY_STRATEGY.get("path_segments", []):
            test_path = f"/{segment}"
            result = await self.test_endpoint(test_path)
            if result and result.status_code < 400:
                found_paths.add(test_path)
                print(f"      ✅ Found: {test_path}")
        
        print("   🔍 Testing path combinations...")
        # Test common path combinations
        common_combinations = [
            "/api/users", "/api/books", "/api/admin", "/api/auth",
            "/v1/users", "/v1/books", "/v1/admin", "/v1/auth",
            "/users/admin", "/books/admin", "/admin/users", "/auth/users",
            "/api/v1/users", "/api/v1/books", "/api/v1/admin"
        ]
        
        for combo in common_combinations:
            result = await self.test_endpoint(combo)
            if result and result.status_code < 400:
                found_paths.add(combo)
                print(f"      ✅ Found: {combo}")
        
        print("   🔍 Testing with file extensions...")
        # Test discovered paths with different file extensions
        base_paths = ["/api", "/v1", "/users", "/books", "/admin", "/auth"]
        for base_path in base_paths:
            for ext in Config.DISCOVERY_STRATEGY.get("file_extensions", []):
                test_path = f"{base_path}{ext}"
                result = await self.test_endpoint(test_path)
                if result and result.status_code < 400:
                    found_paths.add(test_path)
                    print(f"      ✅ Found: {test_path}")
        
        print("   🔍 Testing numeric variations...")
        # Test numeric variations of discovered paths
        numeric_paths = ["/user", "/book", "/order", "/product", "/customer"]
        for base_path in numeric_paths:
            for num in [1, 2, 3, 10, 100, 1000]:
                test_path = f"{base_path}/{num}"
                result = await self.test_endpoint(test_path)
                if result and result.status_code < 400:
                    found_paths.add(test_path)
                    print(f"      ✅ Found: {test_path}")
                
                # Test with query parameters
                test_path_with_params = f"{base_path}/{num}?id={num}&page=1"
                result = await self.test_endpoint(test_path_with_params)
                if result and result.status_code < 400:
                    found_paths.add(test_path_with_params)
                    print(f"      ✅ Found: {test_path_with_params}")
        
        print("   🔍 Testing HTTP method variations...")
        # Test different HTTP methods on discovered paths
        for method in Config.DISCOVERY_STRATEGY.get("http_methods", []):  # Now only GET, POST, PUT, DELETE
            for path in list(found_paths)[:10]:  # Limit to first 10 to avoid too many requests
                result = await self.test_endpoint(path, method)
                if result and result.status_code < 400:
                    found_paths.add(f"{path} [{method}]")
                    print(f"      ✅ Found: {path} [{method}]")
        
        return found_paths
    
    async def _smart_pattern_expansion(self, base_paths: Set[str]) -> Set[str]:
        """
        Smartly expand discovered paths by learning from successful responses.
        This method attempts to identify common patterns in successful responses
        and generate new variations that might be valid endpoints.
        """
        expanded_paths = set()
        
        # Analyze successful responses to learn patterns
        successful_responses = [r for r in self.scan_results if r.status_code < 400]
        
        if not successful_responses:
            return base_paths # No successful responses to learn from
            
        # Identify common patterns in successful responses
        common_patterns = set()
        for result in successful_responses:
            # Look for URL patterns in response body
            url_patterns = re.findall(r'["\'](/[^"\']*?/?)["\']', result.response_body)
            for pattern in url_patterns:
                if self._is_valid_api_path(pattern):
                    common_patterns.add(pattern)
            
            # Look for href attributes
            href_patterns = re.findall(r'href=["\']([^"\']*?)["\']', result.response_body)
            for href in href_patterns:
                if href.startswith('/') and self._is_valid_api_path(href):
                    common_patterns.add(href)
            
            # Look for API endpoint patterns in JSON responses
            json_patterns = re.findall(r'["\']([^"\']*?/v[0-9]+)["\']', result.response_body)
            for pattern in json_patterns:
                if pattern.startswith('/') and self._is_valid_api_path(pattern):
                    common_patterns.add(pattern)
            
            # Look for common API patterns
            api_patterns = re.findall(r'["\']([^"\']*?/(?:api|v[0-9]+|users?|books?|admin|auth))["\']', result.response_body)
            for pattern in api_patterns:
                if pattern.startswith('/') and self._is_valid_api_path(pattern):
                    common_patterns.add(pattern)
            
            # Look for potential endpoint hints in error messages
            error_patterns = re.findall(r'["\']([^"\']*?/(?:endpoint|route|path))["\']', result.response_body)
            for pattern in error_patterns:
                if pattern.startswith('/') and self._is_valid_api_path(pattern):
                    common_patterns.add(pattern)
        
        # Add learned patterns to discovered_paths
        expanded_paths.update(common_patterns)
        print(f"   ✅ Smartly expanded by learning from {len(successful_responses)} successful responses.")
        
        return expanded_paths
    
    async def _extract_paths_from_responses(self) -> Set[str]:
        """Extract potential API paths from response bodies."""
        paths = set()
        
        for result in self.scan_results:
            if result.response_body:
                # Look for URL patterns in response
                url_patterns = re.findall(r'["\'](/[^"\']*?/?)["\']', result.response_body)
                for pattern in url_patterns:
                    if self._is_valid_api_path(pattern):
                        paths.add(pattern)
                
                # Look for href attributes
                href_patterns = re.findall(r'href=["\']([^"\']*?)["\']', result.response_body)
                for href in href_patterns:
                    if href.startswith('/') and self._is_valid_api_path(href):
                        paths.add(href)
                
                # Look for API endpoint patterns in JSON responses
                json_patterns = re.findall(r'["\']([^"\']*?/v[0-9]+)["\']', result.response_body)
                for pattern in json_patterns:
                    if pattern.startswith('/') and self._is_valid_api_path(pattern):
                        paths.add(pattern)
                
                # Look for common API patterns
                api_patterns = re.findall(r'["\']([^"\']*?/(?:api|v[0-9]+|users?|books?|admin|auth))["\']', result.response_body)
                for pattern in api_patterns:
                    if pattern.startswith('/') and self._is_valid_api_path(pattern):
                        paths.add(pattern)
                
                # Look for potential endpoint hints in error messages
                error_patterns = re.findall(r'["\']([^"\']*?/(?:endpoint|route|path))["\']', result.response_body)
                for pattern in error_patterns:
                    if pattern.startswith('/') and self._is_valid_api_path(pattern):
                        paths.add(pattern)
        
        return paths
    
    def _is_valid_api_path(self, path: str) -> bool:
        """Check if a path looks like a valid API endpoint."""
        # Filter out static files and common non-API paths
        invalid_patterns = [
            r'\.(css|js|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot)$',
            r'^/(favicon|robots|sitemap)',
            r'^/(static|assets|images|css|js)/'
            # Removed the admin/login/register/auth filter as these are valid API endpoints
        ]
        
        for pattern in invalid_patterns:
            if re.search(pattern, path, re.IGNORECASE):
                return False
        
        return len(path) > 1 and not path.endswith('.')
    
    async def _expand_paths_with_methods(self, base_paths: Set[str]) -> Set[str]:
        """Expand base paths by testing different HTTP methods."""
        expanded_paths = set()
        
        for path in base_paths:
            expanded_paths.add(path)
            
            # Note: We don't add method-specific entries here because scan_endpoints
            # will test all methods for each discovered path separately.
            # This prevents duplicate path entries in the discovered_paths set.
        
        return expanded_paths
    
    async def analyze_endpoint(self, path: str) -> Dict[str, any]:
        """Analyze a discovered endpoint comprehensively."""
        analysis = {
            "path": path,
            "supported_methods": [],
            "parameters": {},
            "response_info": {},
            "authentication": {},
            "security_headers": {}
        }
        
        # Test all HTTP methods
        for method in Config.HTTP_METHODS:  # Now only GET, POST, PUT, DELETE
            result = await self.test_endpoint(path, method)
            if result and result.status_code < 400:
                analysis["supported_methods"].append(method)
                
                # Analyze response for this method
                method_analysis = await self._analyze_response(result)
                analysis["response_info"][method] = method_analysis
        
        # Analyze parameters from path
        path_params = re.findall(r'\{([^}]+)\}', path)
        if path_params:
            analysis["parameters"]["path_params"] = path_params
        
        # Look for query parameter patterns in responses
        query_params = await self._extract_query_params(path)
        if query_params:
            analysis["parameters"]["query_params"] = query_params
        
        return analysis
    
    async def _analyze_response(self, result: ScanResult) -> Dict[str, any]:
        """Analyze a single response for insights."""
        analysis = {
            "status_code": result.status_code,
            "content_type": result.response_headers.get("content-type", ""),
            "response_size": len(result.response_body),
            "response_time": result.response_time,
            "headers": result.response_headers,
            "body_preview": result.response_body[:500] if result.response_body else ""
        }
        
        # Try to parse JSON response
        if result.response_body and "application/json" in result.response_headers.get("content-type", ""):
            try:
                json_data = json.loads(result.response_body)
                analysis["json_structure"] = self._analyze_json_structure(json_data)
            except:
                pass
        
        return analysis
    
    def _analyze_json_structure(self, data: any, max_depth: int = 3) -> Dict[str, any]:
        """Analyze JSON structure for insights."""
        if max_depth <= 0:
            return {"type": "max_depth_reached"}
        
        if isinstance(data, dict):
            return {
                "type": "object",
                "keys": list(data.keys()),
                "sample_values": {k: str(v)[:100] for k, v in list(data.items())[:5]}
            }
        elif isinstance(data, list):
            return {
                "type": "array",
                "length": len(data),
                "sample_items": [self._analyze_json_structure(item, max_depth - 1) for item in data[:3]]
            }
        else:
            return {
                "type": type(data).__name__,
                "value": str(data)[:100]
            }
    
    async def _extract_query_params(self, path: str) -> List[str]:
        """Extract potential query parameters from responses."""
        params = set()
        
        for result in self.scan_results:
            if result.path == path and result.response_body:
                # Look for query parameter patterns
                param_patterns = re.findall(r'["\']([a-zA-Z_][a-zA-Z0-9_]*)=[^"\']*["\']', result.response_body)
                params.update(param_patterns)
        
        return list(params)
    
    def filter_results_by_status(self, min_status: int = 200, max_status: int = 399) -> List[ScanResult]:
        """Filter scan results by status code range."""
        return [r for r in self.scan_results if min_status <= r.status_code <= max_status]
    
    def filter_results_by_method(self, method: str) -> List[ScanResult]:
        """Filter scan results by HTTP method."""
        return [r for r in self.scan_results if r.method.upper() == method.upper()]
    
    def filter_results_by_path_pattern(self, pattern: str) -> List[ScanResult]:
        """Filter scan results by path pattern (regex)."""
        import re
        regex = re.compile(pattern, re.IGNORECASE)
        return [r for r in self.scan_results if regex.search(r.path)]
    
    def get_successful_endpoints(self) -> List[ScanResult]:
        """Get all successful endpoint responses."""
        return self.filter_results_by_status(200, 399)
    
    def get_error_endpoints(self) -> List[ScanResult]:
        """Get all error endpoint responses."""
        return [r for r in self.scan_results if r.status_code >= 400]
    

    

    
    async def _security_context_analysis(self, discovered_paths: Set[str]) -> Set[str]:
        """Perform security context analysis on discovered endpoints."""
        security_paths = set()
        print("   🔍 Testing security-related endpoints...")
        
        # Authentication and authorization endpoints
        auth_endpoints = [
            "/auth", "/login", "/logout", "/register", "/signup", "/signin",
            "/admin", "/admin/users", "/admin/settings", "/admin/config",
            "/user/profile", "/user/settings", "/user/password", "/user/account",
            "/api/keys", "/api/tokens", "/api/auth", "/api/security",
            "/oauth", "/oauth2", "/saml", "/jwt", "/token", "/refresh",
            "/password/reset", "/password/forgot", "/email/verify", "/phone/verify"
        ]
        
        # Health and monitoring endpoints
        health_endpoints = [
            "/health", "/status", "/ping", "/healthcheck", "/ready", "/live",
            "/metrics", "/stats", "/debug", "/info", "/version", "/build",
            "/monitoring", "/probe", "/liveness", "/readiness"
        ]
        
        # Configuration and system endpoints
        config_endpoints = [
            "/config", "/configuration", "/settings", "/preferences",
            "/backup", "/restore", "/export", "/import", "/download", "/upload",
            "/system", "/admin", "/management", "/console", "/dashboard"
        ]
        
        # Test all security-related endpoints
        all_security_endpoints = auth_endpoints + health_endpoints + config_endpoints
        
        for endpoint in all_security_endpoints:
            result = await self.test_endpoint(endpoint)
            if result and result.status_code < 400:
                security_paths.add(endpoint)
                status_emoji = "🟢" if result.status_code < 300 else "🟡"
                print(f"      {status_emoji} Found security endpoint: {endpoint} [{result.status_code}]")
        
        print("   🔍 Testing for security misconfigurations...")
        
        # Common misconfiguration paths
        misconfig_paths = [
            "/.env", "/.git", "/.gitignore", "/.htaccess", "/.htpasswd",
            "/robots.txt", "/sitemap.xml", "/crossdomain.xml", "/clientaccesspolicy.xml",
            "/.well-known/security.txt", "/.well-known/host-meta", "/.well-known/robots.txt",
            "/api/v1/", "/api/v2/", "/api/v3/", "/api/", "/v1/", "/v2/", "/v3/",
            "/swagger", "/swagger-ui", "/swagger.json", "/openapi", "/openapi.json",
            "/graphql", "/graphiql", "/playground", "/docs", "/redoc", "/rapidoc"
        ]
        
        # Test for potential information disclosure
        info_disclosure_paths = [
            "/error", "/errors", "/exception", "/stack", "/trace", "/debug",
            "/phpinfo", "/info", "/server-info", "/status", "/server-status",
            "/.git/config", "/.git/HEAD", "/.git/logs/HEAD", "/.git/index",
            "/package.json", "/composer.json", "/requirements.txt", "/pom.xml",
            "/web.config", "/.htaccess", "/nginx.conf", "/apache.conf"
        ]
        
        all_misconfig_paths = misconfig_paths + info_disclosure_paths
        
        for path in all_misconfig_paths:
            result = await self.test_endpoint(path)
            if result and result.status_code < 400:
                security_paths.add(path)
                if result.status_code < 300:
                    print(f"      ⚠️  Found potential misconfiguration: {path} [{result.status_code}]")
                else:
                    print(f"      🔍 Found accessible path: {path} [{result.status_code}]")
        
        # Test for common API versioning patterns
        print("   🔍 Testing API versioning patterns...")
        version_patterns = [
            "/api/v1", "/api/v2", "/api/v3", "/v1", "/v2", "/v3",
            "/api/1", "/api/2", "/api/3", "/1", "/2", "/3",
            "/api/alpha", "/api/beta", "/api/dev", "/api/staging", "/api/prod"
        ]
        
        for pattern in version_patterns:
            result = await self.test_endpoint(pattern)
            if result and result.status_code < 400:
                security_paths.add(pattern)
                print(f"      🔍 Found API version: {pattern} [{result.status_code}]")
        
        return security_paths
    
    async def save_scan_results(self, filename: str = None) -> str:
        """Save scan results to a JSON file (only successful requests)."""
        if not filename:
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            filename = f"scan_results_{timestamp}.json"
        
        filepath = f"output/{filename}"
        
        # Ensure output directory exists
        import os
        os.makedirs("output", exist_ok=True)
        
        # Filter for successful requests only (status codes < 400)
        successful_results = [r for r in self.scan_results if r.status_code < 400]
        
        # Prepare data for serialization
        serializable_results = []
        for result in successful_results:
            serializable_result = {
                "path": result.path,
                "method": result.method,
                "status_code": result.status_code,
                "response_headers": dict(result.response_headers),
                "response_body": result.response_body,
                "response_time": result.response_time,
                "response_size": len(result.response_body) if result.response_body else 0
            }
            serializable_results.append(serializable_result)
        
        scan_data = {
            "scan_summary": self.get_scan_summary(),
            "successful_endpoints": serializable_results,
            "total_successful": len(successful_results),
            "discovered_endpoints": list(self.discovered_endpoints),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "base_url": self.base_url
        }
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(scan_data, f, indent=2, ensure_ascii=False)
        
        print(f"💾 Scan results saved to: {filepath} ({len(successful_results)} successful endpoints)")
        return filepath
    
    def print_scan_summary(self):
        """Print a formatted summary of the scan results."""
        summary = self.get_scan_summary()
        
        print("\n" + "="*60)
        print("🔍 HTTP SCAN SUMMARY (SUPPORTED ENDPOINTS ONLY)")
        print("="*60)
        print(f"📊 Supported Endpoints: {summary['total_requests']}")
        print(f"✅ All Supported: {summary['successful_requests']}")
        print(f"📈 Success Rate: {summary['success_rate']:.1f}%")
        print(f"⏱️  Avg Response Time: {summary['average_response_time']:.3f}s")
        print(f"🛣️  Unique Paths: {summary['unique_paths']}")
        print("="*60)
        
        # Show top discovered endpoints (only supported ones)
        if self.scan_results:
            print("\n🏆 TOP SUPPORTED ENDPOINTS:")
            # Only show endpoints that are actually supported (2xx, 3xx, 401, 403)
            supported_results = [r for r in self.scan_results if self._is_method_supported(r.status_code, r.response_body, r.method, r.path)]
            supported_results.sort(key=lambda x: x.response_time)  # Sort by response time
            
            for i, result in enumerate(supported_results[:10], 1):
                status_emoji = "🟢" if result.status_code < 300 else "🟡"
                print(f"   {i:2d}. {status_emoji} {result.path} [{result.method}] - {result.status_code} ({result.response_time:.3f}s)")
        
        print("="*60 + "\n")
    
    def _print_progress(self, current: int, total: int, description: str):
        """Print progress bar for long-running operations."""
        if total == 0:
            return
        
        percentage = (current / total) * 100
        bar_length = 30
        filled_length = int(bar_length * current // total)
        bar = '█' * filled_length + '-' * (bar_length - filled_length)
        
        print(f"\r   {description}: [{bar}] {percentage:.1f}% ({current}/{total})", end='', flush=True)
        
        if current == total:
            print()  # New line when complete
    
    async def scan_with_progress(self, max_endpoints: int = 100) -> List[str]:
        """Perform a comprehensive scan with progress tracking."""
        print("🚀 Starting comprehensive HTTP endpoint discovery...")
        print(f"🎯 Target: {self.base_url}")
        print(f"⏱️  Estimated time: {max_endpoints * Config.DISCOVERY_DELAY / Config.RATE_LIMIT_REQUESTS_PER_SECOND:.1f} seconds")
        print()
        
        discovered_paths = await self.discover_endpoints()
        
        # Limit the number of endpoints to analyze
        if len(discovered_paths) > max_endpoints:
            print(f"⚠️  Limiting analysis to first {max_endpoints} endpoints (found {len(discovered_paths)})")
            discovered_paths = list(discovered_paths)[:max_endpoints]
        
        print(f"\n🔍 Analyzing {len(discovered_paths)} discovered endpoints...")
        
        # Analyze each endpoint with progress tracking
        for i, path in enumerate(discovered_paths, 1):
            self._print_progress(i, len(discovered_paths), f"Analyzing endpoints")
            await self.analyze_endpoint(path)
        
        print(f"\n✅ Scan completed! Found {len(discovered_paths)} endpoints")
        
        # Print summary and save results
        self.print_scan_summary()
        await self.save_scan_results()
        
        return discovered_paths
    
    def get_scan_summary(self) -> Dict[str, any]:
        """Get a summary of the scanning results (only supported endpoints)."""
        # Only count supported endpoints
        supported_results = [r for r in self.scan_results if self._is_method_supported(r.status_code, r.response_body, r.method, r.path)]
        total_supported = len(supported_results)
        
        return {
            "total_requests": total_supported,
            "successful_requests": total_supported,  # All supported endpoints are considered successful
            "failed_requests": 0,  # We don't count unsupported as failed
            "success_rate": 100.0,  # All supported endpoints are successful
            "average_response_time": sum(r.response_time for r in supported_results) / total_supported if total_supported > 0 else 0,
            "unique_paths": len(set(r.path for r in supported_results))
        }

    def _analyze_response_content(self, response_body: str, content_type: str = None) -> Dict[str, any]:
        """Analyze response content for patterns and structure."""
        analysis = {
            "content_type": content_type,
            "size": len(response_body),
            "is_json": False,
            "is_xml": False,
            "is_html": False,
            "is_text": False,
            "has_links": False,
            "has_forms": False,
            "estimated_endpoints": [],
            "security_indicators": []
        }
        
        if not response_body:
            return analysis
            
        # Content type detection
        if content_type:
            if 'json' in content_type.lower():
                analysis["is_json"] = True
            elif 'xml' in content_type.lower():
                analysis["is_xml"] = True
            elif 'html' in content_type.lower():
                analysis["is_html"] = True
            elif 'text' in content_type.lower():
                analysis["is_text"] = True
        
        # Auto-detect content type if not specified
        if not analysis["is_json"] and not analysis["is_xml"] and not analysis["is_html"]:
            if response_body.strip().startswith('{') or response_body.strip().startswith('['):
                analysis["is_json"] = True
            elif response_body.strip().startswith('<'):
                if '<html' in response_body.lower():
                    analysis["is_html"] = True
                else:
                    analysis["is_xml"] = True
            else:
                analysis["is_text"] = True
        
        # Extract potential endpoints from content
        if analysis["is_json"]:
            try:
                import json
                data = json.loads(response_body)
                analysis["estimated_endpoints"] = self._extract_endpoints_from_json(data)
            except:
                pass
        elif analysis["is_html"]:
            analysis["has_links"] = '<a href=' in response_body.lower()
            analysis["has_forms"] = '<form' in response_body.lower()
            analysis["estimated_endpoints"] = self._extract_endpoints_from_html(response_body)
        
        # Security indicators
        security_patterns = [
            'error', 'exception', 'stack trace', 'debug', 'internal server error',
            'sql', 'database', 'password', 'token', 'key', 'secret', 'admin',
            'config', 'environment', 'system', 'server', 'version'
        ]
        
        for pattern in security_patterns:
            if pattern.lower() in response_body.lower():
                analysis["security_indicators"].append(pattern)
        
        return analysis
    
    def _extract_endpoints_from_json(self, data: any, path: str = "") -> List[str]:
        """Extract potential endpoints from JSON structure."""
        endpoints = []
        
        if isinstance(data, dict):
            for key, value in data.items():
                current_path = f"{path}/{key}" if path else f"/{key}"
                
                # Check if this looks like an endpoint
                if key in ['paths', 'endpoints', 'routes', 'api']:
                    if isinstance(value, dict):
                        endpoints.extend(self._extract_endpoints_from_json(value, current_path))
                elif isinstance(value, (dict, list)):
                    endpoints.extend(self._extract_endpoints_from_json(value, current_path))
                else:
                    # Check if the value looks like a path
                    if isinstance(value, str) and value.startswith('/'):
                        endpoints.append(value)
                        
        elif isinstance(data, list):
            for item in data:
                endpoints.extend(self._extract_endpoints_from_json(item, path))
        
        return list(set(endpoints))
    
    def _extract_endpoints_from_html(self, html_content: str) -> List[str]:
        """Extract potential endpoints from HTML content."""
        endpoints = []
        
        # Extract href attributes
        import re
        href_pattern = r'href=["\']([^"\']+)["\']'
        href_matches = re.findall(href_pattern, html_content)
        
        for href in href_matches:
            if href.startswith('/') and href not in endpoints:
                endpoints.append(href)
        
        # Extract form actions
        action_pattern = r'action=["\']([^"\']+)["\']'
        action_matches = re.findall(action_pattern, html_content)
        
        for action in action_matches:
            if action.startswith('/') and action not in endpoints:
                endpoints.append(action)
        
        return endpoints

    def validate_configuration(self) -> bool:
        """Validate that the scanner is properly configured."""
        validation_errors = []
        
        # Check if base URL is set
        if not self.base_url:
            validation_errors.append("Base URL is not set")
        
        # Check if required configuration values are present
        if not hasattr(Config, 'VAMPI_BASE_URL') or not Config.VAMPI_BASE_URL:
            validation_errors.append("VAMPI_BASE_URL not configured")
        
        if not hasattr(Config, 'RATE_LIMIT_REQUESTS_PER_SECOND'):
            validation_errors.append("RATE_LIMIT_REQUESTS_PER_SECOND not configured")
        
        if not hasattr(Config, 'DISCOVERY_DELAY'):
            validation_errors.append("DISCOVERY_DELAY not configured")
            
        # Validate LLM rate limiting configuration
        if not hasattr(Config, 'LLM_RATE_LIMIT_REQUESTS_PER_SECOND'):
            validation_errors.append("LLM_RATE_LIMIT_REQUESTS_PER_SECOND not configured")
            
        if not hasattr(Config, 'LLM_DELAY_BETWEEN_ANALYSES'):
            validation_errors.append("LLM_DELAY_BETWEEN_ANALYSES not configured")
            
        if not hasattr(Config, 'LLM_MAX_RETRIES'):
            validation_errors.append("LLM_MAX_RETRIES not configured")
        
        # Check if output directory exists or can be created
        try:
            import os
            os.makedirs("output", exist_ok=True)
        except Exception as e:
            validation_errors.append(f"Cannot create output directory: {str(e)}")
        
        if validation_errors:
            print("❌ Configuration validation failed:")
            for error in validation_errors:
                print(f"   - {error}")
            return False
        
        print("✅ Configuration validation passed")
        return True
    
    def get_scanner_info(self) -> Dict[str, any]:
        """Get information about the scanner configuration and capabilities."""
        return {
            "base_url": self.base_url,
            "rate_limit": getattr(Config, 'RATE_LIMIT_REQUESTS_PER_SECOND', 'Not set'),
            "discovery_delay": getattr(Config, 'DISCOVERY_DELAY', 'Not set'),
            "llm_rate_limit": getattr(Config, 'LLM_RATE_LIMIT_REQUESTS_PER_SECOND', 'Not set'),
            "llm_delay_between_analyses": getattr(Config, 'LLM_DELAY_BETWEEN_ANALYSES', 'Not set'),
            "llm_max_retries": getattr(Config, 'LLM_MAX_RETRIES', 'Not set'),
            "max_retries": getattr(Config, 'MAX_RETRIES', 'Not set'),
            "timeout": getattr(Config, 'TIMEOUT', 'Not set'),
            "user_agent": getattr(Config, 'USER_AGENT', 'Not set'),
            "capabilities": [
                "Common path discovery",
                "Pattern-based discovery",
                "Query parameter testing",
                "API documentation extraction",
                "Versioning pattern detection",
                "Brute force enumeration",
                "Smart pattern expansion",
                "Security context analysis",
                "Response content analysis",
                "Multiple export formats",
                "LLM API rate limiting",
                "Smart retry logic with exponential backoff"
            ]
        }

    def export_to_json_detailed(self, filename: str = None) -> str:
        """Export detailed scan results to JSON format with content analysis (only successful requests)."""
        if not filename:
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            filename = f"detailed_scan_results_{timestamp}.json"
        filepath = f"output/{filename}"
        import os
        os.makedirs("output", exist_ok=True)
        
        # Filter for successful requests only (status codes < 400)
        successful_results = [r for r in self.scan_results if r.status_code < 400]
        
        detailed_results = []
        for result in successful_results:
            # Analyze response content
            content_analysis = self._analyze_response_content(
                result.response_body, 
                result.response_headers.get('content-type', '')
            )
            
            detailed_result = {
                "path": result.path,
                "method": result.method,
                "status_code": result.status_code,
                "response_headers": dict(result.response_headers),
                "response_body": result.response_body,
                "response_time": result.response_time,
                "response_size": len(result.response_body) if result.response_body else 0,
                "content_analysis": content_analysis,
                "security_score": self._calculate_security_score(result, content_analysis)
            }
            detailed_results.append(detailed_result)
        
        scan_data = {
            "scan_summary": self.get_scan_summary(),
            "scanner_info": self.get_scanner_info(),
            "successful_endpoints_detailed": detailed_results,
            "total_successful": len(successful_results),
            "discovered_endpoints": list(self.discovered_endpoints),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "base_url": self.base_url
        }
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(scan_data, f, indent=2, ensure_ascii=False)
        
        print(f"💾 Detailed JSON results exported to: {filepath} ({len(successful_results)} successful endpoints)")
        return filepath

    def _analyze_endpoint_for_export(self, result: ScanResult) -> Dict[str, any]:
        """Analyze an endpoint to extract information for the standardized export format."""
        # Extract path parameters
        path_params = []
        if '{' in result.path:
            import re
            path_params = re.findall(r'\{([^}]+)\}', result.path)
        
        # Extract query parameters from response analysis
        query_params = []
        if result.response_body:
            content_analysis = self._analyze_response_content(
                result.response_body, 
                result.response_headers.get('content-type', '')
            )
            # Look for query parameters in the response
            if content_analysis.get("is_json"):
                try:
                    import json
                    data = json.loads(result.response_body)
                    if isinstance(data, dict):
                        query_params = list(data.keys())
                except:
                    pass
        
        # Determine authentication requirements
        auth_required = False
        auth_type = None
        headers = []
        
        if 'authorization' in result.response_headers:
            auth_required = True
            auth_type = 'JWT'  # Default assumption
            headers.append('Authorization')
        elif 'cookie' in result.response_headers:
            auth_required = True
            auth_type = 'Session'
            headers.append('Cookie')
        
        # Determine risk level
        risk_level = "Low"
        risk_factors = []
        
        sensitive_paths = ['admin', 'config', 'debug', 'error', 'internal', 'system', 'auth', 'login', 'user', 'password']
        if any(path in result.path.lower() for path in sensitive_paths):
            risk_level = "High"
            risk_factors.extend(['data_exposure', 'authentication_bypass'])
        elif any(path in result.path.lower() for path in ['api', 'v1', 'v2']):
            risk_level = "Medium"
            risk_factors.append('api_endpoint')
        
        # Determine response types
        response_types = []
        content_type = result.response_headers.get('content-type', '')
        if 'json' in content_type.lower():
            response_types.append('application/json')
        elif 'xml' in content_type.lower():
            response_types.append('application/xml')
        elif 'html' in content_type.lower():
            response_types.append('text/html')
        else:
            response_types.append('text/plain')
        
        # Determine discovery method
        discovered_via = "endpoint_scanning"
        if result.path in self.security_context_paths:
            discovered_via = "security_context_analysis"
        elif any(pattern in result.path for pattern in ['/docs', '/swagger', '/openapi']):
            discovered_via = "documentation_scanning"
        
        return {
            "id": f"EP{len(self.scan_results or []):03d}",
            "path": result.path,
            "methods": [result.method],
            "description": self._generate_endpoint_description(result),
            "parameters": {
                "query_params": query_params,
                "path_params": path_params,
                "headers": headers
            },
            "authentication_required": auth_required,
            "authentication_type": auth_type,
            "risk_level": risk_level,
            "risk_factors": risk_factors,
            "response_types": response_types,
            "discovered_via": discovered_via
        }
    
    def _generate_endpoint_description(self, result: ScanResult) -> str:
        """Generate a human-readable description for an endpoint based on its path and response."""
        path = result.path.lower()
        
        if 'user' in path or 'users' in path:
            if 'login' in path or 'auth' in path:
                return "User authentication endpoint"
            elif 'register' in path or 'signup' in path:
                return "User registration endpoint"
            else:
                return "User management endpoint"
        elif 'admin' in path:
            return "Administrative endpoint"
        elif 'api' in path:
            return "API endpoint"
        elif 'docs' in path or 'swagger' in path:
            return "API documentation endpoint"
        elif 'health' in path or 'status' in path:
            return "Health check endpoint"
        else:
            return "General endpoint"
    
    def _extract_authentication_mechanisms(self) -> List[Dict[str, any]]:
        """Extract authentication mechanisms from discovered endpoints."""
        auth_mechanisms = []
        
        # Look for JWT authentication
        jwt_endpoints = [r.path for r in self.scan_results if 'authorization' in r.response_headers]
        if jwt_endpoints:
            auth_mechanisms.append({
                "type": "JWT",
                "endpoints": jwt_endpoints,
                "token_location": "header",
                "header_name": "Authorization"
            })
        
        # Look for session-based authentication
        session_endpoints = [r.path for r in self.scan_results if 'cookie' in r.response_headers]
        if session_endpoints:
            auth_mechanisms.append({
                "type": "Session",
                "endpoints": session_endpoints,
                "token_location": "cookie",
                "header_name": "Cookie"
            })
        
        return auth_mechanisms
    
    def _extract_api_structure(self) -> Dict[str, any]:
        """Extract API structure information from discovered endpoints."""
        base_paths = set()
        versions = set()
        common_patterns = []
        
        for result in self.scan_results:
            path = result.path
            
            # Extract base paths
            if '/' in path:
                parts = path.split('/')
                if len(parts) > 1:
                    base_paths.add(f"/{parts[1]}")
            
            # Extract versions
            if '/v' in path:
                import re
                version_match = re.search(r'/v(\d+)', path)
                if version_match:
                    versions.add(f"v{version_match.group(1)}")
            
            # Detect common patterns
            if path.endswith('.json'):
                common_patterns.append("JSON_responses")
            elif 'api' in path.lower():
                common_patterns.append("REST")
        
        # Remove duplicates and sort
        common_patterns = list(set(common_patterns))
        if not common_patterns:
            common_patterns = ["REST", "JSON_responses"]
        
        return {
            "base_paths": sorted(list(base_paths)),
            "versions": sorted(list(versions)),
            "common_patterns": common_patterns
        }

    def export_to_json(self, filename: str = None) -> str:
        """Export scan results to JSON format matching the standardized structure."""
        if not filename:
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            filename = f"scan_results_{timestamp}.json"
        filepath = f"output/{filename}"
        import os
        os.makedirs("output", exist_ok=True)
        
        # Filter for successful requests only (status codes < 400)
        successful_results = [r for r in self.scan_results if r.status_code < 400]
        
        # Analyze endpoints for export
        endpoints = []
        for result in successful_results:
            endpoint_data = self._analyze_endpoint_for_export(result)
            endpoints.append(endpoint_data)
        
        # Extract authentication mechanisms
        auth_mechanisms = self._extract_authentication_mechanisms()
        
        # Extract API structure
        api_structure = self._extract_api_structure()
        
        # Create the standardized export structure
        export_data = {
            "discovery_summary": {
                "total_endpoints": len(endpoints),
                "discovery_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "target_application": "VAmPI",  # This could be made configurable
                "base_url": self.base_url
            },
            "endpoints": endpoints,
            "authentication_mechanisms": auth_mechanisms,
            "api_structure": api_structure
        }
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(export_data, f, indent=2, ensure_ascii=False)
        
        print(f"💾 Standardized JSON results exported to: {filepath} ({len(endpoints)} endpoints)")
        return filepath
    
    def _calculate_security_score(self, result: ScanResult, content_analysis: Dict[str, any]) -> int:
        """Calculate a security score for an endpoint based on various factors."""
        score = 100  # Start with perfect score
        
        # Deduct points for error responses (potential information disclosure)
        if result.status_code >= 500:
            score -= 30
        elif result.status_code >= 400:
            score -= 15
        
        # Deduct points for security indicators in content
        security_indicators = content_analysis.get("security_indicators", [])
        score -= len(security_indicators) * 5
        
        # Deduct points for sensitive endpoints
        sensitive_paths = ['admin', 'config', 'debug', 'error', 'internal', 'system']
        if any(path in result.path.lower() for path in sensitive_paths):
            score -= 20
        
        # Deduct points for missing security headers
        security_headers = ['x-frame-options', 'x-content-type-options', 'x-xss-protection']
        for header in security_headers:
            if header not in result.response_headers:
                score -= 5
        
        return max(0, score)
    
    def export_security_report(self, filename: str = None) -> str:
        """Export a comprehensive security report of the scan results."""
        if not filename:
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            filename = f"security_report_{timestamp}.md"
        filepath = f"output/{filename}"
        import os
        os.makedirs("output", exist_ok=True)
        
        with open(filepath, 'w', encoding='utf-8') as md_file:
            md_file.write("# 🔒 Comprehensive Security Scan Report\n\n")
            md_file.write(f"**Target URL:** `{self.base_url}`\n")
            md_file.write(f"**Scan Date:** {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            md_file.write(f"**Scanner Version:** {self.get_scanner_info().get('version', 'Unknown')}\n\n")
            
            # Executive Summary
            successful_results = [r for r in self.scan_results if r.status_code < 400]
            error_results = [r for r in self.scan_results if r.status_code >= 400]
            sensitive_endpoints = [r for r in successful_results if any(
                path in r.path.lower() for path in ['admin', 'config', 'debug', 'error', 'internal', 'system', 'auth', 'login']
            )]
            
            # Calculate overall security score
            overall_score = self._calculate_overall_security_score(successful_results)
            score_emoji = "🟢" if overall_score >= 80 else "🟡" if overall_score >= 60 else "🔴"
            
            md_file.write("## 📊 Executive Summary\n\n")
            md_file.write(f"{score_emoji} **Overall Security Score:** {overall_score}/100\n\n")
            md_file.write(f"- **Total Endpoints Scanned:** {len(self.scan_results)}\n")
            md_file.write(f"- **Successful Endpoints:** {len(successful_results)}\n")
            md_file.write(f"- **Error Responses:** {len(error_results)}\n")
            md_file.write(f"- **Sensitive Endpoints:** {len(sensitive_endpoints)}\n")
            md_file.write(f"- **Security Context Endpoints:** {len(getattr(self, 'security_context_paths', set()))}\n\n")
            
            # Security Context Analysis Results
            if hasattr(self, 'security_context_paths') and self.security_context_paths:
                md_file.write("## 🔍 Security Context Analysis\n\n")
                md_file.write("The following endpoints were discovered through security-focused discovery patterns:\n\n")
                
                # Group by category
                auth_endpoints = [p for p in self.security_context_paths if any(
                    auth in p.lower() for auth in ['auth', 'login', 'admin', 'user']
                )]
                health_endpoints = [p for p in self.security_context_paths if any(
                    health in p.lower() for health in ['health', 'status', 'ping', 'metrics']
                )]
                config_endpoints = [p for p in self.security_context_paths if any(
                    config in p.lower() for config in ['config', 'settings', 'system', 'backup']
                )]
                api_endpoints = [p for p in self.security_context_paths if any(
                    api in p.lower() for api in ['api', 'swagger', 'openapi', 'graphql']
                )]
                
                if auth_endpoints:
                    md_file.write("### 🔐 Authentication & Authorization\n")
                    for endpoint in auth_endpoints:
                        md_file.write(f"- `{endpoint}`\n")
                    md_file.write("\n")
                
                if health_endpoints:
                    md_file.write("### 📈 Health & Monitoring\n")
                    for endpoint in health_endpoints:
                        md_file.write(f"- `{endpoint}`\n")
                    md_file.write("\n")
                
                if config_endpoints:
                    md_file.write("### ⚙️ Configuration & System\n")
                    for endpoint in config_endpoints:
                        md_file.write(f"- `{endpoint}`\n")
                    md_file.write("\n")
                
                if api_endpoints:
                    md_file.write("### 📚 API Documentation & Discovery\n")
                    for endpoint in api_endpoints:
                        md_file.write(f"- `{endpoint}`\n")
                    md_file.write("\n")
            
            # High-Risk Endpoints
            if sensitive_endpoints:
                md_file.write("## ⚠️ High-Risk Endpoints\n\n")
                md_file.write("| Path | Method | Status | Risk Level | Security Score |\n")
                md_file.write("|------|--------|--------|------------|----------------|\n")
                
                for result in sensitive_endpoints:
                    content_analysis = self._analyze_response_content(result.response_body, result.response_headers.get('content-type'))
                    security_score = self._calculate_security_score(result, content_analysis)
                    risk_level = "🔴 HIGH" if any(path in result.path.lower() for path in ['admin', 'config', 'auth']) else "🟡 MEDIUM"
                    md_file.write(f"| `{result.path}` | {result.method} | {result.status_code} | {risk_level} | {security_score}/100 |\n")
                md_file.write("\n")
            
            # Security Headers Analysis
            md_file.write("## 🛡️ Security Headers Analysis\n\n")
            security_headers = {
                'x-frame-options': 'Clickjacking Protection',
                'x-content-type-options': 'MIME Type Sniffing Protection',
                'x-xss-protection': 'XSS Protection',
                'strict-transport-security': 'HTTPS Enforcement',
                'content-security-policy': 'Content Security Policy',
                'referrer-policy': 'Referrer Information Control',
                'permissions-policy': 'Feature Policy Control'
            }
            
            md_file.write("| Header | Purpose | Coverage | Status |\n")
            md_file.write("|--------|---------|----------|--------|\n")
            
            for header, purpose in security_headers.items():
                endpoints_with_header = [r for r in successful_results if header in r.response_headers]
                coverage = f"{len(endpoints_with_header)}/{len(successful_results)}"
                status = "✅" if len(endpoints_with_header) == len(successful_results) else "⚠️" if len(endpoints_with_header) > 0 else "❌"
                md_file.write(f"| `{header}` | {purpose} | {coverage} | {status} |\n")
            
            md_file.write("\n")
            
            # Content Security Analysis
            md_file.write("## 🔍 Content Security Analysis\n\n")
            content_issues = []
            for result in successful_results:
                content_analysis = self._analyze_response_content(result.response_body, result.response_headers.get('content-type'))
                if content_analysis.get('security_indicators'):
                    content_issues.append((result, content_analysis))
            
            if content_issues:
                md_file.write("### Potential Security Issues in Content\n\n")
                md_file.write("| Endpoint | Issue Type | Details |\n")
                md_file.write("|----------|------------|---------|\n")
                
                for result, analysis in content_issues[:10]:  # Limit to top 10
                    indicators = analysis.get('security_indicators', [])
                    md_file.write(f"| `{result.path}` | {', '.join(indicators[:3])} | {len(indicators)} issues found |\n")
                md_file.write("\n")
            else:
                md_file.write("✅ No obvious security issues detected in response content.\n\n")
            
            # Error Handling Analysis
            if error_results:
                md_file.write("## 🚨 Error Handling Analysis\n\n")
                error_types = {}
                for result in error_results:
                    error_type = f"{result.status_code} - {self._get_status_description(result.status_code)}"
                    error_types[error_type] = error_types.get(error_type, 0) + 1
                
                md_file.write("| Error Type | Count | Risk Level |\n")
                md_file.write("|------------|-------|------------|\n")
                
                for error_type, count in sorted(error_types.items()):
                    risk = "🔴 HIGH" if "500" in error_type else "🟡 MEDIUM" if "400" in error_type else "🟢 LOW"
                    md_file.write(f"| {error_type} | {count} | {risk} |\n")
                md_file.write("\n")
            
            # Detailed Security Recommendations
            md_file.write("## 🎯 Security Recommendations\n\n")
            
            # Header recommendations
            missing_headers = []
            for header in security_headers.keys():
                endpoints_with_header = [r for r in successful_results if header in r.response_headers]
                if len(endpoints_with_header) < len(successful_results):
                    missing_headers.append(header)
            
            if missing_headers:
                md_file.write("### Security Headers\n")
                md_file.write("- Implement missing security headers:\n")
                for header in missing_headers:
                    md_file.write(f"  - `{header}`: {security_headers[header]}\n")
                md_file.write("\n")
            
            # Endpoint security recommendations
            if sensitive_endpoints:
                md_file.write("### Access Control\n")
                md_file.write("- Implement proper authentication and authorization for sensitive endpoints\n")
                md_file.write("- Consider implementing IP whitelisting for administrative endpoints\n")
                md_file.write("- Use role-based access control (RBAC) for different user types\n\n")
            
            # Error handling recommendations
            if len([r for r in self.scan_results if r.status_code >= 500]) > 0:
                md_file.write("### Error Handling\n")
                md_file.write("- Implement proper error handling to prevent information disclosure\n")
                md_file.write("- Use generic error messages for production environments\n")
                md_file.write("- Log errors securely without exposing sensitive information\n\n")
            
            # General security recommendations
            md_file.write("### General Security\n")
            md_file.write("- Enable HTTPS for all endpoints\n")
            md_file.write("- Implement rate limiting to prevent abuse\n")
            md_file.write("- Regular security audits and penetration testing\n")
            md_file.write("- Keep dependencies updated and patched\n")
            md_file.write("- Monitor for suspicious activities and anomalies\n\n")
            
            # Scan Methodology
            md_file.write("## 🔬 Scan Methodology\n\n")
            md_file.write("This security scan was performed using the following approach:\n\n")
            md_file.write("- **Endpoint Discovery:** Comprehensive path discovery using multiple strategies\n")
            md_file.write("- **Security Context Analysis:** Targeted testing of security-related endpoints\n")
            md_file.write("- **Response Analysis:** Deep analysis of response content and headers\n")
            md_file.write("- **Security Scoring:** Multi-factor security assessment for each endpoint\n")
            md_file.write("- **Risk Assessment:** Classification of endpoints by security risk level\n\n")
            
            md_file.write("---\n")
            md_file.write(f"*Report generated by Vampi Agent Security Scanner on {time.strftime('%Y-%m-%d %H:%M:%S')}*")
        
        print(f"💾 Comprehensive security report exported to: {filepath}")
        return filepath
    
    def _calculate_overall_security_score(self, successful_results: List[ScanResult]) -> int:
        """Calculate overall security score for all successful endpoints."""
        if not successful_results:
            return 0
        
        total_score = 0
        for result in successful_results:
            content_analysis = self._analyze_response_content(result.response_body, result.response_headers.get('content-type'))
            total_score += self._calculate_security_score(result, content_analysis)
        
        return total_score // len(successful_results)
    
    def _get_status_description(self, status_code: int) -> str:
        """Get human-readable description for HTTP status codes."""
        status_descriptions = {
            400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
            405: "Method Not Allowed", 406: "Not Acceptable", 407: "Proxy Authentication Required",
            408: "Request Timeout", 409: "Conflict", 410: "Gone", 411: "Length Required",
            412: "Precondition Failed", 413: "Payload Too Large", 414: "URI Too Long",
            415: "Unsupported Media Type", 416: "Range Not Satisfiable", 417: "Expectation Failed",
            500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway",
            503: "Service Unavailable", 504: "Gateway Timeout", 505: "HTTP Version Not Supported"
        }
        return status_descriptions.get(status_code, "Unknown Error")
    
    def get_unique_endpoints_by_path(self) -> Set[str]:
        """Get all unique endpoint paths (regardless of HTTP method)."""
        return set(r.path for r in self.scan_results)
    
    def get_discovery_statistics(self) -> Dict[str, any]:
        """Get comprehensive statistics about the discovery process."""
        unique_paths = self.get_unique_endpoints_by_path()
        unique_endpoint_methods = set((r.path, r.method) for r in self.scan_results)
        
        # Get actually supported methods
        supported_methods_by_path = self.get_all_supported_methods()
        actually_supported_combinations = set()
        for path, methods in supported_methods_by_path.items():
            for method in methods:
                actually_supported_combinations.add((path, method))
        
        # Group scan results by path
        results_by_path = {}
        for result in self.scan_results:
            if result.path not in results_by_path:
                results_by_path[result.path] = []
            results_by_path[result.path].append(result)
        
        # Count methods per path (both attempted and actually supported)
        attempted_methods_per_path = {}
        supported_methods_per_path = {}
        for path, results in results_by_path.items():
            attempted_methods_per_path[path] = len(set(r.method for r in results))
            supported_methods_per_path[path] = len(supported_methods_by_path.get(path, []))
        
        return {
            "total_discovered_paths": len(unique_paths),
            "total_scan_results": len(self.scan_results),
            "unique_endpoint_method_combinations": len(unique_endpoint_methods),
            "actually_supported_combinations": len(actually_supported_combinations),
            "average_methods_per_path": sum(supported_methods_per_path.values()) / len(supported_methods_per_path) if supported_methods_per_path else 0,
            "average_attempted_methods_per_path": sum(attempted_methods_per_path.values()) / len(attempted_methods_per_path) if attempted_methods_per_path else 0,
            "paths_with_multiple_methods": len([p for p, count in supported_methods_per_path.items() if count > 1]),
            "paths_with_single_method": len([p for p, count in supported_methods_per_path.items() if count == 1]),
            "paths_with_no_supported_methods": len([p for p, count in supported_methods_per_path.items() if count == 0]),
            "deduplication_ratio": len(unique_endpoint_methods) / len(self.scan_results) if self.scan_results else 1.0,
            "method_success_rate": len(actually_supported_combinations) / len(unique_endpoint_methods) if unique_endpoint_methods else 0.0
        }

    def export_unique_endpoints_summary(self, filename: str = None) -> str:
        """Export a clean summary of unique endpoints with their supported methods."""
        if not filename:
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            filename = f"unique_endpoints_summary_{timestamp}.md"
        
        filepath = f"output/{filename}"
        
        # Ensure output directory exists
        import os
        os.makedirs("output", exist_ok=True)
        
        # Group scan results by path
        endpoints_by_path = {}
        for result in self.scan_results:
            if result.path not in endpoints_by_path:
                endpoints_by_path[result.path] = []
            endpoints_by_path[result.path].append(result)
        
        # Create summary
        with open(filepath, 'w', encoding='utf-8') as md_file:
            md_file.write("# 🔍 Unique API Endpoints Summary\n\n")
            md_file.write(f"**Target URL:** `{self.base_url}`\n")
            md_file.write(f"**Scan Date:** {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            
            # Statistics
            stats = self.get_discovery_statistics()
            md_file.write("## 📊 Discovery Statistics\n\n")
            md_file.write(f"- **Total Unique Endpoint Paths:** {stats['total_discovered_paths']}\n")
            md_file.write(f"- **Total Scan Results:** {stats['total_scan_results']}\n")
            md_file.write(f"- **Unique Endpoint-Method Combinations:** {stats['unique_endpoint_method_combinations']}\n")
            md_file.write(f"- **Average Methods per Path:** {stats['average_methods_per_path']:.1f}\n")
            md_file.write(f"- **Paths with Multiple Methods:** {stats['paths_with_multiple_methods']}\n")
            md_file.write(f"- **Paths with Single Method:** {stats['paths_with_single_method']}\n")
            md_file.write(f"- **Paths with No Supported Methods:** {stats['paths_with_no_supported_methods']}\n")
            md_file.write(f"- **Deduplication Ratio:** {stats['deduplication_ratio']:.2f}\n")
            md_file.write(f"- **Method Success Rate:** {stats['method_success_rate']:.2f}\n\n")
            
            # Unique endpoints with methods
            md_file.write("## 🎯 Unique Endpoints with Supported Methods\n\n")
            md_file.write("| Path | Supported Methods | Status Codes | Response Types |\n")
            md_file.write("|------|-------------------|--------------|----------------|\n")
            
            for path, results in sorted(endpoints_by_path.items()):
                methods = sorted(list(set(r.method for r in results)))
                status_codes = sorted(list(set(r.status_code for r in results)))
                response_types = []
                
                for result in results:
                    content_type = result.response_headers.get('content-type', '')
                    if 'json' in content_type.lower():
                        response_types.append('JSON')
                    elif 'xml' in content_type.lower():
                        response_types.append('XML')
                    elif 'html' in content_type.lower():
                        response_types.append('HTML')
                    else:
                        response_types.append('Text')
                
                response_types = sorted(list(set(response_types)))
                
                md_file.write(f"| `{path}` | {', '.join(methods)} | {', '.join(map(str, status_codes))} | {', '.join(response_types)} |\n")
            
            md_file.write("\n")
            md_file.write("---\n")
            md_file.write(f"*Report generated by Vampi Agent on {time.strftime('%Y-%m-%d %H:%M:%S')}*")
        
        print(f"💾 Unique endpoints summary exported to: {filepath}")
        return filepath

    def get_supported_methods_for_path(self, path: str) -> List[str]:
        """Get only the HTTP methods that are actually supported by a specific endpoint."""
        supported_methods = []
        for result in self.scan_results:
            if result.path == path and self._is_method_supported(result.status_code, result.response_body, result.method, result.path):
                supported_methods.append(result.method)
        return list(set(supported_methods))  # Remove duplicates
    
    def get_all_supported_methods(self) -> Dict[str, List[str]]:
        """Get a mapping of path -> list of actually supported HTTP methods."""
        supported_methods_by_path = {}
        for result in self.scan_results:
            if result.path not in supported_methods_by_path:
                supported_methods_by_path[result.path] = []
            if self._is_method_supported(result.status_code, result.response_body, result.method, result.path):
                supported_methods_by_path[result.path].append(result.method)
        
        # Remove duplicates and sort
        for path in supported_methods_by_path:
            supported_methods_by_path[path] = sorted(list(set(supported_methods_by_path[path])))
        
        return supported_methods_by_path

    def print_method_validation_summary(self):
        """Print a summary of which HTTP methods were attempted vs actually supported."""
        print("\n🔍 HTTP Method Validation Summary:")
        print("=" * 60)
        
        comparison = self.get_method_comparison_summary()
        
        for path, methods_info in sorted(comparison.items()):
            # Show only endpoint and supported methods
            if methods_info["supported"]:
                print(f"{path}: {', '.join(methods_info['supported'])}")
            else:
                print(f"{path}: No supported methods")
        
        # Overall statistics
        stats = self.get_discovery_statistics()
        print(f"\n📊 Method Validation Statistics:")
        print(f"   • Total attempted combinations: {stats['unique_endpoint_method_combinations']}")
        print(f"   • Actually supported combinations: {stats['actually_supported_combinations']}")
        # Safely format statistics
        method_success_rate = stats.get('method_success_rate', 0.0) or 0.0
        print(f"   • Method success rate: {method_success_rate:.1%}")
        print(f"   • Paths with no supported methods: {stats['paths_with_no_supported_methods']}")
        
        # Add detailed breakdown of why methods were filtered out
        print(f"\n🔍 Detailed Method Filtering Breakdown:")
        print("   Methods are filtered out if they return:")
        print("   • 404 Not Found (endpoint doesn't exist)")
        print("   • 405 Method Not Allowed (method not supported)")
        print("   • 501 Not Implemented (method not implemented)")
        print("   • 5xx Server Errors (server issues, not method support)")
        print("   • Connection errors or timeouts")
        print("   • Inappropriate methods on auth endpoints (e.g., DELETE on login)")

    def print_auth_endpoint_validation_debug(self):
        """Print detailed debug information about auth endpoint validation."""
        if not self.scan_results:
            print("No scan results to analyze.")
            return
        
        print("\n🔐 AUTH ENDPOINT VALIDATION DEBUG")
        print("=" * 60)
        
        # Find all auth endpoints
        auth_endpoints = []
        for result in self.scan_results:
            if self._is_auth_endpoint(result.path):
                auth_endpoints.append(result)
        
        if not auth_endpoints:
            print("No auth endpoints found in scan results.")
            return
        
        # Group by path
        auth_by_path = {}
        for result in auth_endpoints:
            if result.path not in auth_by_path:
                auth_by_path[result.path] = []
            auth_by_path[result.path].append(result)
        
        for path, results in sorted(auth_by_path.items()):
            print(f"\n🔐 {path}")
            print(f"   Expected methods: {self._get_expected_methods_for_endpoint(path)}")
            
            for result in results:
                is_supported = self._is_method_supported(
                    result.status_code, result.response_body, result.method, path
                )
                support_indicator = "✅" if is_supported else "❌"
                print(f"   {support_indicator} {result.method}: {result.status_code}")
                
                # Show why it was accepted/rejected
                if result.method not in self._get_expected_methods_for_endpoint(path):
                    if result.status_code >= 200 and result.status_code < 400:
                        print(f"      🚫 REJECTED: {result.method} returned {result.status_code} but is inappropriate for auth endpoint")
                        print(f"         This is the VAmPI-style issue we're fixing!")
                    else:
                        print(f"      🚫 REJECTED: {result.method} returned {result.status_code} and is inappropriate for auth endpoint")
                else:
                    print(f"      ✅ ACCEPTED: {result.method} is appropriate for auth endpoint")
        
        print("\n" + "=" * 60)

    def test_auth_endpoint_validation_logic(self, path: str, method: str, status_code: int, response_body: str = ""):
        """
        Test the auth endpoint validation logic with specific parameters.
        This helps debug validation issues without running a full scan.
        """
        print(f"\n🧪 TESTING AUTH ENDPOINT VALIDATION LOGIC")
        print(f"Path: {path}")
        print(f"Method: {method}")
        print(f"Status Code: {status_code}")
        print(f"Response Body: {response_body[:100]}{'...' if len(response_body) > 100 else ''}")
        print("-" * 50)
        
        # Test the validation logic
        is_auth = self._is_auth_endpoint(path)
        print(f"🔐 Is Auth Endpoint: {is_auth}")
        
        if is_auth:
            expected_methods = self._get_expected_methods_for_endpoint(path)
            print(f"📋 Expected Methods: {expected_methods}")
            
            is_method_expected = self._is_method_expected_for_endpoint(path, method)
            print(f"✅ Is Method Expected: {is_method_expected}")
            
            is_supported = self._is_method_supported(status_code, response_body, method, path)
            print(f"🎯 Final Result - Method Supported: {is_supported}")
            
            if not is_supported and status_code >= 200 and status_code < 400:
                print(f"🚫 VAmPI ISSUE DETECTED: {method} returned {status_code} on auth endpoint but was correctly rejected!")
            elif is_supported and not is_method_expected:
                print(f"⚠️  VALIDATION FAILURE: {method} was accepted but should have been rejected!")
            else:
                print(f"✅ Validation working correctly")
        else:
            print(f"📁 Not an auth endpoint - standard validation applies")
            is_supported = self._is_method_supported(status_code, response_body, method, path)
            print(f"🎯 Final Result - Method Supported: {is_supported}")
        
        print("-" * 50)

    def get_valid_scan_results_for_analysis(self) -> List[ScanResult]:
        """Get only the scan results that represent actually supported HTTP methods."""
        valid_results = []
        for result in self.scan_results:
            if self._is_method_supported(result.status_code, result.response_body, result.method, result.path):
                valid_results.append(result)
        return valid_results

    def get_method_comparison_summary(self) -> Dict[str, Dict[str, List[str]]]:
        """Get a comparison of attempted vs actually supported methods for each path."""
        comparison = {}
        
        # Group results by path
        results_by_path = {}
        for result in self.scan_results:
            if result.path not in results_by_path:
                results_by_path[result.path] = []
            results_by_path[result.path].append(result)
        
        for path, results in results_by_path.items():
            attempted_methods = sorted(list(set(r.method for r in results)))
            supported_methods = sorted(list(set(r.method for r in results if self._is_method_supported(r.status_code, r.response_body, r.method, path))))
            
            comparison[path] = {
                "attempted": attempted_methods,
                "supported": supported_methods,
                "filtered_out": [m for m in attempted_methods if m not in supported_methods]
            }
        
        return comparison
