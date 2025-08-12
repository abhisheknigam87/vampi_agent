"""
Configuration module for the API Discovery Agent.
Loads environment variables and provides configuration settings.
"""

import os
from typing import Optional
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

class Config:
    """Configuration class for the API Discovery Agent."""
    
    # Google Gemini API Configuration
    GOOGLE_GEMINI_API_KEY: str = os.getenv("GOOGLE_GEMINI_API_KEY", "")
    GEMINI_API_KEY: str = GOOGLE_GEMINI_API_KEY  # Alias for compatibility
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")  # Current recommended model
    GEMINI_MODEL_NAME: str = os.getenv("GEMINI_MODEL_NAME", "gemini-2.5-flash")  # Alias for compatibility
    
    # VAmPI Application Configuration
    VAMPI_BASE_URL: str = os.getenv("VAMPI_BASE_URL", "http://localhost:5000")
    VAMPI_TIMEOUT: int = int(os.getenv("VAMPI_TIMEOUT", "30"))
    
    # Discovery Agent Configuration
    DISCOVERY_DELAY: float = float(os.getenv("DISCOVERY_DELAY", "0.1"))  # Reduced for faster discovery
    MAX_CONCURRENT_REQUESTS: int = int(os.getenv("MAX_CONCURRENT_REQUESTS", "5"))
    MAX_DISCOVERY_DEPTH: int = int(os.getenv("MAX_DISCOVERY_DEPTH", "3"))
    
    # Output Configuration
    OUTPUT_DIR: str = os.getenv("OUTPUT_DIR", "./output")
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    
    # Debug Configuration
    DEBUG_MODE: bool = os.getenv("DEBUG_MODE", "false").lower() == "true"
    DEBUG_METHOD_VALIDATION: bool = os.getenv("DEBUG_METHOD_VALIDATION", "false").lower() == "true"
    
    # Rate Limiting
    RATE_LIMIT_REQUESTS_PER_SECOND: float = float(os.getenv("RATE_LIMIT_REQUESTS_PER_SECOND", "2.0"))
    RATE_LIMIT_BURST_SIZE: int = int(os.getenv("RATE_LIMIT_BURST_SIZE", "5"))

    # LLM Configuration
    LLM_RATE_LIMIT_REQUESTS_PER_SECOND: float = float(os.getenv("LLM_RATE_LIMIT_REQUESTS_PER_SECOND", "0.167"))  # 10 requests per minute
    LLM_RATE_LIMIT_BURST_SIZE: int = int(os.getenv("LLM_RATE_LIMIT_BURST_SIZE", "2"))
    LLM_DELAY_BETWEEN_ANALYSES: float = float(os.getenv("LLM_DELAY_BETWEEN_ANALYSES", "6.0"))
    LLM_MAX_RETRIES: int = int(os.getenv("LLM_MAX_RETRIES", "3"))
    LLM_RETRY_DELAY: float = float(os.getenv("LLM_RETRY_DELAY", "2.0"))

    # LLM Model Configuration
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_GEMINI_API_KEY", "")
    GEMINI_MODEL_NAME: str = os.getenv("GEMINI_MODEL_NAME") or os.getenv("GEMINI_MODEL", "gemini-1.5-flash")

    # Method Validation Configuration
    METHOD_VALIDATION_STRICT_MODE: bool = os.getenv("METHOD_VALIDATION_STRICT_MODE", "true").lower() == "true"
    METHOD_VALIDATION_REQUIRE_RESPONSE_BODY: bool = os.getenv("METHOD_VALIDATION_REQUIRE_RESPONSE_BODY", "true").lower() == "true"
    METHOD_VALIDATION_MAX_PATH_DEPTH: int = int(os.getenv("METHOD_VALIDATION_MAX_PATH_DEPTH", "5"))
    METHOD_VALIDATION_ALLOW_PARAMETERIZED_404: bool = os.getenv("METHOD_VALIDATION_ALLOW_PARAMETERIZED_404", "true").lower() == "true"
    METHOD_VALIDATION_PERMISSIVE_LEGITIMATE: bool = os.getenv("METHOD_VALIDATION_PERMISSIVE_LEGITIMATE", "true").lower() == "true"
    
    # Common API Paths for Discovery
    COMMON_API_PATHS = [
        "/api", "/api/v1", "/api/v2", "/v1", "/v2",
        "/users", "/books", "/admin", "/auth", "/login",
        "/register", "/profile", "/settings", "/data"
    ]

    # Enhanced Discovery Patterns
    DISCOVERY_PATTERNS = {
        "numeric_ids": ["/user/{id}", "/product/{id}", "/order/{id}", "/book/{id}"],
        "string_params": ["/user/{username}", "/product/{name}", "/category/{type}"],
        "nested_resources": ["/users/{id}/profile", "/users/{id}/orders", "/books/{id}/reviews"],
        "query_params": ["?id=1", "?page=1", "?limit=10", "?search=test", "?sort=name"],
        "version_patterns": ["/v1", "/v2", "/v3", "/beta", "/alpha", "/staging"]
    }

    # Comprehensive Discovery Strategy
    DISCOVERY_STRATEGY = {
        # Brute force common path segments
        "path_segments": [
            "api", "v1", "v2", "v3", "beta", "alpha", "dev", "test", "staging",
            "user", "users", "admin", "auth", "login", "register", "profile",
            "book", "books", "order", "orders", "product", "products",
            "customer", "customers", "data", "info", "status", "health",
            "config", "settings", "preferences", "account", "dashboard",
            "report", "reports", "analytics", "metrics", "stats", "statistics",
            "file", "files", "upload", "download", "media", "image", "images",
            "search", "query", "filter", "sort", "page", "pagination",
            "create", "update", "delete", "remove", "add", "edit", "modify"
        ],
        
        # Common HTTP status codes to test
        "status_codes": [200, 201, 204, 301, 302, 307, 308, 400, 401, 403, 404, 405, 500],
        
        # Common file extensions to test
        "file_extensions": ["", ".json", ".xml", ".yaml", ".yml", ".txt", ".html", ".htm", ".php", ".asp", ".aspx"],
        
        # Common HTTP methods to test
        "http_methods": ["GET", "POST", "PUT", "DELETE"],
        
        # Common headers to test
        "test_headers": {
            "Accept": ["application/json", "application/xml", "text/html", "*/*"],
            "Content-Type": ["application/json", "application/x-www-form-urlencoded"],
            "User-Agent": ["Mozilla/5.0", "API-Client/1.0", "curl/7.68.0"]
        }
    }

    # Common Query Parameters to Test
    COMMON_QUERY_PARAMS = [
        "id", "page", "limit", "offset", "count", "size", "start", "end",
        "search", "query", "filter", "sort", "order", "direction",
        "username", "email", "name", "title", "description", "category",
        "status", "type", "format", "version", "key", "token", "api_key"
    ]

    # Common HTTP Methods to Test
    HTTP_METHODS = ["GET", "POST", "PUT", "DELETE"]
    
    @classmethod
    def validate(cls) -> bool:
        """Validate that required configuration is present."""
        if not cls.GOOGLE_GEMINI_API_KEY or cls.GOOGLE_GEMINI_API_KEY == "your_gemini_api_key_here":
            print("❌ GOOGLE_GEMINI_API_KEY is required. Please set it in your .env file.")
            print("   Get your API key from: https://makersuite.google.com/app/apikey")
            return False
        
        print(f"✅ Using Gemini model: {cls.GEMINI_MODEL}")
        print("   If you encounter model errors, try updating GEMINI_MODEL in your .env file")
        print("   Recommended models: gemini-2.5-flash, gemini-1.5-flash, gemini-1.5-pro")
        
        if not cls.VAMPI_BASE_URL:
            print("❌ VAMPI_BASE_URL is required.")
            return False
            
        print("✅ Configuration validated successfully!")
        return True
    
    @classmethod
    def print_config(cls):
        """Print current configuration for debugging."""
        print("\n🔧 Current Configuration:")
        print(f"   VAmPI Base URL: {cls.VAMPI_BASE_URL}")
        print(f"   Discovery Delay: {cls.DISCOVERY_DELAY}s")
        print(f"   Max Concurrent Requests: {cls.MAX_CONCURRENT_REQUESTS}")
        print(f"   Max Discovery Depth: {cls.MAX_DISCOVERY_DEPTH}")
        print(f"   Rate Limit: {cls.RATE_LIMIT_REQUESTS_PER_SECOND} req/s")
        print(f"   LLM Rate Limit: {cls.LLM_RATE_LIMIT_REQUESTS_PER_SECOND} req/s")
        print(f"   LLM Delay Between Analyses: {cls.LLM_DELAY_BETWEEN_ANALYSES}s")
        print(f"   LLM Max Retries: {cls.LLM_MAX_RETRIES}")
        print(f"   LLM Retry Delay: {cls.LLM_RETRY_DELAY}s")
        print(f"   HTTP Methods: {', '.join(cls.HTTP_METHODS)}")
        print(f"   Method Validation Strict Mode: {'✅ Enabled' if cls.METHOD_VALIDATION_STRICT_MODE else '❌ Disabled'}")
        print(f"   Output Directory: {cls.OUTPUT_DIR}")
        print()
