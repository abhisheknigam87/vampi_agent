"""
Data models for the API Discovery Agent.
Defines the structure for discovered endpoints and analysis results.
"""

from typing import List, Dict, Optional, Any
from pydantic import BaseModel, Field
from datetime import datetime, timezone
from enum import Enum

class RiskLevel(str, Enum):
    """Risk level enumeration for endpoints."""
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

class DiscoveryMethod(str, Enum):
    """Method used to discover the endpoint."""
    ENDPOINT_SCANNING = "endpoint_scanning"
    DOCUMENTATION_PARSING = "documentation_parsing"
    ERROR_ANALYSIS = "error_analysis"
    PATTERN_RECOGNITION = "pattern_recognition"
    RESPONSE_ANALYSIS = "response_analysis"

class AuthenticationType(str, Enum):
    """Type of authentication required."""
    NONE = "None"
    JWT = "JWT"
    SESSION = "Session"
    API_KEY = "API_Key"
    BASIC = "Basic"
    OAUTH = "OAuth"
    UNKNOWN = "Unknown"

class HTTPMethod(str, Enum):
    """HTTP methods enumeration."""
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"

class EndpointParameters(BaseModel):
    """Model for endpoint parameters."""
    path_parameters: List[Dict[str, Any]] = Field(default_factory=list, description="Path parameters with details")
    query_parameters: List[Dict[str, Any]] = Field(default_factory=list, description="Query parameters with details")
    body_parameters: List[Dict[str, Any]] = Field(default_factory=list, description="Body parameters with details")
    required_parameters: List[Dict[str, Any]] = Field(default_factory=list, description="Required parameters")
    optional_parameters: List[Dict[str, Any]] = Field(default_factory=list, description="Optional parameters")

class EndpointResponse(BaseModel):
    """Model for endpoint response information."""
    response_types: List[str] = Field(default_factory=list, description="Supported response types")
    data_exposure: str = Field(default="unknown", description="Level of data exposure")
    sensitive_data: List[str] = Field(default_factory=list, description="Types of sensitive data exposed")
    error_handling: str = Field(default="unknown", description="Error handling approach")
    rate_limiting: str = Field(default="unknown", description="Rate limiting implementation")

class SecurityRisk(BaseModel):
    """Model for security risk assessment."""
    risk_level: str = Field(default="unknown", description="Overall risk level")
    risk_factors: List[str] = Field(default_factory=list, description="Factors contributing to risk")
    vulnerability_types: List[str] = Field(default_factory=list, description="Types of vulnerabilities")
    attack_vectors: List[str] = Field(default_factory=list, description="Potential attack vectors")
    mitigation_suggestions: List[str] = Field(default_factory=list, description="Suggested mitigations")

class AuthenticationMechanism(BaseModel):
    """Model for authentication mechanisms."""
    type: str = Field(default="none", description="Authentication type")
    endpoints: List[str] = Field(default_factory=list, description="Endpoints using this authentication")
    token_location: Optional[str] = Field(default=None, description="Where the token is located")
    header_name: Optional[str] = Field(default=None, description="Header name for authentication")
    additional_info: Dict[str, Any] = Field(default_factory=dict)

class DiscoveredEndpoint(BaseModel):
    """Model for a discovered API endpoint."""
    id: str = Field(description="Unique identifier for the endpoint")
    path: str = Field(description="Endpoint path")
    methods: List[str] = Field(description="Supported HTTP methods")
    endpoint_type: str = Field(default="unknown", description="Type of endpoint")
    business_function: str = Field(default="unknown", description="Business function of endpoint")
    data_sensitivity: str = Field(default="unknown", description="Data sensitivity level")
    description: str = Field(default="", description="Description of the endpoint")
    authentication_required: bool = Field(default=False, description="Whether authentication is required")
    authentication_type: str = Field(default="none", description="Type of authentication")
    authentication_mechanisms: List[AuthenticationMechanism] = Field(default_factory=list, description="Authentication mechanisms")
    parameters: EndpointParameters = Field(default_factory=EndpointParameters, description="Endpoint parameters")
    response: EndpointResponse = Field(default_factory=EndpointResponse, description="Response information")
    risk_level: str = Field(default="unknown", description="Security risk level")
    risk_factors: List[str] = Field(default_factory=list, description="Factors contributing to risk assessment")
    vulnerability_types: List[str] = Field(default_factory=list, description="Types of vulnerabilities")
    attack_vectors: List[str] = Field(default_factory=list, description="Potential attack vectors")
    mitigation_suggestions: List[str] = Field(default_factory=list, description="Suggested mitigations")
    headers: List[str] = Field(default_factory=list, description="Required headers")
    input_validation: str = Field(default="unknown", description="Input validation approach")
    injection_risks: List[str] = Field(default_factory=list, description="Injection attack risks")
    session_management: str = Field(default="unknown", description="Session management approach")
    authorization_levels: List[str] = Field(default_factory=list, description="Authorization levels")
    response_types: List[str] = Field(default_factory=list, description="Supported response types")
    data_exposure: str = Field(default="unknown", description="Level of data exposure")
    sensitive_data: List[str] = Field(default_factory=list, description="Types of sensitive data exposed")
    error_handling: str = Field(default="unknown", description="Error handling approach")
    rate_limiting: str = Field(default="unknown", description="Rate limiting implementation")
    discovery_method: str = Field(default="unknown", description="Method used to discover this endpoint")
    
    # API Structure Analysis fields
    base_paths: List[str] = Field(default_factory=list, description="Base API paths identified")
    versions: List[str] = Field(default_factory=list, description="API versions identified")
    common_patterns: List[str] = Field(default_factory=list, description="Common API patterns identified")
    architecture_type: str = Field(default="unknown", description="Type of API architecture")
    endpoint_categories: List[str] = Field(default_factory=list, description="Categories of endpoints")
    versioning_strategy: str = Field(default="unknown", description="API versioning strategy used")
    api_standards: List[str] = Field(default_factory=list, description="API standards followed")
    resource_patterns: List[str] = Field(default_factory=list, description="Resource naming patterns")
    security_patterns: List[str] = Field(default_factory=list, description="Security patterns identified")
    discovery_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class APIStructure(BaseModel):
    """Model for overall API structure."""
    base_paths: List[str] = Field(description="Base API paths discovered")
    versions: List[str] = Field(description="API versions found")
    common_patterns: List[str] = Field(description="Common API design patterns")
    architecture_type: Optional[str] = Field(default=None, description="API architecture type")
    documentation_urls: List[str] = Field(default_factory=list, description="Documentation URLs found")

class DiscoverySummary(BaseModel):
    """Model for discovery summary."""
    total_endpoints: int = Field(description="Total number of endpoints discovered")
    discovery_timestamp: str = Field(description="When discovery was completed")
    target_application: str = Field(description="Target application name")
    base_url: str = Field(description="Base URL of the target application")
    scan_duration: float = Field(description="Scan duration in seconds")
    success_rate: Optional[float] = Field(default=None, description="Success rate of discovery")
    discovery_duration: Optional[float] = Field(default=None, description="Total discovery duration")

class APIDiscoveryResult(BaseModel):
    """Complete result of API discovery process."""
    discovery_summary: DiscoverySummary
    discovered_endpoints: List[Dict[str, Any]]  # Changed from List[DiscoveredEndpoint] to List[Dict[str, Any]]
    authentication_mechanisms: List[AuthenticationMechanism]
    api_structure: APIStructure
    scan_results: List[Any] = Field(default_factory=list)
    discovery_methods: List[str] = Field(default_factory=list)
    error: Optional[str] = Field(default=None, description="Error message if discovery failed")
    
    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }
