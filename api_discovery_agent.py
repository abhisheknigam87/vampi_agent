"""
Main API Discovery Agent using LangChain framework.
Orchestrates the discovery process and coordinates all components.
"""

import asyncio
import json
import os
import time
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from pathlib import Path

from pydantic import BaseModel, Field

from config import Config
from models import (
    APIDiscoveryResult, DiscoverySummary, 
    AuthenticationMechanism, APIStructure, RiskLevel, AuthenticationType
)
from http_scanner import HTTPScanner
from llm_analyzer import LLMAnalyzer

class APIDiscoveryAgent:
    """Main API Discovery Agent using LangChain framework."""
    
    def __init__(self):
        self.http_scanner = HTTPScanner()
        self.llm_analyzer = LLMAnalyzer()
        
        # Discovery results
        self.discovered_endpoints: List[Dict[str, Any]] = []
        self.authentication_mechanisms: List[AuthenticationMechanism] = []
        self.api_structure: Optional[APIStructure] = None
        
    async def run_discovery(self) -> APIDiscoveryResult:
        """Run the complete API discovery process."""
        start_time = time.time()
        
        try:
            print("🚀 Starting API Discovery Process...")
            print("=" * 50)
            
            # Step 1: Discover endpoints using HTTP scanner
            print("🔍 Step 1: Discovering API endpoints...")
            discovered_paths = await self.http_scanner.discover_endpoints()
            print(f"✅ Discovered {len(discovered_paths)} potential endpoint paths")
            
            # Step 2: Scan discovered endpoints
            print("🔍 Step 2: Scanning discovered endpoints...")
            scan_results = await self.http_scanner.scan_endpoints(discovered_paths)
            
            # Get unique endpoint paths for reporting
            unique_endpoint_paths = self.http_scanner.get_unique_endpoints_by_path()
            discovery_stats = self.http_scanner.get_discovery_statistics()
            print(f"✅ Scanned {len(scan_results)} unique endpoint-method combinations from {len(unique_endpoint_paths)} unique endpoint paths")
            
            print(f"📊 Discovery Statistics:")
            print(f"   • Total discovered paths: {discovery_stats['total_discovered_paths']}")
            print(f"   • Attempted endpoint-method combinations: {discovery_stats['unique_endpoint_method_combinations']}")
            print(f"   • Actually supported combinations: {discovery_stats['actually_supported_combinations']}")
            # Safely format statistics with fallbacks
            method_success_rate = discovery_stats.get('method_success_rate', 0.0) or 0.0
            avg_methods_per_path = discovery_stats.get('average_methods_per_path', 0.0) or 0.0
            paths_multiple = discovery_stats.get('paths_with_multiple_methods', 0) or 0
            paths_none = discovery_stats.get('paths_with_no_supported_methods', 0) or 0
            dedup_ratio = discovery_stats.get('deduplication_ratio', 0.0) or 0.0
            
            print(f"   • Method success rate: {method_success_rate:.1%}")
            print(f"   • Average supported methods per path: {avg_methods_per_path:.1f}")
            print(f"   • Paths with multiple supported methods: {paths_multiple}")
            print(f"   • Paths with no supported methods: {paths_none}")
            print(f"   • Deduplication ratio: {dedup_ratio:.2f}")
            
            # Step 3: Analyze endpoints using LLM
            print(f"🧠 Analyzing endpoints using LLM...")
            
            # First deduplicate scan results to get proper endpoint data structure
            unique_endpoints = self._deduplicate_endpoints_comprehensive(scan_results)
            print(f"📊 Deduplicated to {len(unique_endpoints)} unique endpoint-method combinations")
            
            # Use consolidated analysis for efficiency (1 call per endpoint, all 6 analysis types)
            analyzed_endpoints = await self._analyze_endpoints_consolidated(unique_endpoints)
            print(f"✅ Analyzed {len(analyzed_endpoints)} actually supported endpoint-method combinations")
            
            # Step 4: Analyze authentication mechanisms
            print("🔐 Step 4: Analyzing authentication mechanisms...")
            auth_mechanisms = await self._analyze_authentication_mechanisms()
            print(f"✅ Identified {len(auth_mechanisms)} authentication mechanisms")
            
            # Step 5: Analyze API structure
            print("🏗️  Step 5: Analyzing API structure...")
            api_structure = await self._analyze_api_structure()
            print(f"✅ API structure analysis complete")
            
            # Step 6: Create comprehensive result
            print("📊 Step 6: Compiling results...")
            
            # Use deduplicated endpoints for summary
            unique_endpoint_paths = set(endpoint['path'] for endpoint in unique_endpoints)
            
            # Calculate success rate
            total_endpoint_methods = len(analyzed_endpoints)
            successful_analyses = sum(1 for endpoint in analyzed_endpoints 
                                    if endpoint.get('llm_analysis_metadata', {}).get('analysis_method') != 'fallback_analysis')
            success_rate = (successful_analyses / total_endpoint_methods * 100) if total_endpoint_methods > 0 else 0.0
            
            result = APIDiscoveryResult(
                discovery_summary=DiscoverySummary(
                    total_endpoints=len(unique_endpoint_paths),  # Count unique paths, not method combinations
                    discovery_timestamp=datetime.now(timezone.utc).isoformat(),
                    target_application="VAmPI",
                    base_url=Config.VAMPI_BASE_URL,
                    scan_duration=time.time() - start_time,
                    success_rate=success_rate,
                    discovery_duration=time.time() - start_time
                ),
                discovered_endpoints=analyzed_endpoints,  # Now contains structured endpoints with 6 analysis types
                authentication_mechanisms=auth_mechanisms,
                api_structure=api_structure,
                scan_results=scan_results,
                discovery_methods=["http_scanning", "llm_analysis", "pattern_recognition"]
            )
            
            print(f"🎉 API Discovery Process Completed Successfully!")
            print(f"📊 Summary: {len(unique_endpoint_paths)} unique endpoint paths, {len(analyzed_endpoints)} unique endpoint-method combinations")
            print("=" * 50)
            
            # Clean up resources
            await self.http_scanner.cleanup()
            
            return result
            
        except Exception as e:
            print(f"❌ Error during discovery process: {str(e)}")
            # Clean up resources even on error
            try:
                await self.http_scanner.cleanup()
            except:
                pass
            return await self._create_partial_result(start_time, str(e))
    
    async def _analyze_endpoints_consolidated(self, unique_endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Analyze endpoints using consolidated analysis (1 LLM call per endpoint, all 6 analysis types).
        
        This is the primary analysis approach:
        - 1 LLM call per endpoint (instead of 6 separate calls)
        - All 6 analysis types in single prompt
        - Most reliable and efficient method
        - 48 endpoints = 48 LLM calls (well within 200/day limit)
        """
        analyzed_endpoints = []
        
        print(f"🧠 Using consolidated analysis: 1 LLM call per endpoint with all 6 analysis types")
        print(f"📊 Total endpoints: {len(unique_endpoints)}, Total LLM calls: {len(unique_endpoints)}")
        print(f"💰 API usage: {len(unique_endpoints)} calls (vs 288 with individual analysis)")
        print(f"🔍 Starting analysis of {len(unique_endpoints)} endpoints...")
        
        # Process endpoints one by one with consolidated analysis
        for i, endpoint_data in enumerate(unique_endpoints):
            try:
                print(f"🔍 Analyzing endpoint {i+1}/{len(unique_endpoints)}: {endpoint_data['path']} [{endpoint_data['method']}]")
                
                # Use consolidated analysis (1 call, all 6 analysis types)
                analyzed_endpoint = await self.llm_analyzer.analyze_endpoint_consolidated(endpoint_data)
                analyzed_endpoints.append(analyzed_endpoint)
                
                print(f"✅ Consolidated analysis completed for {endpoint_data['path']}")
                
                # Add small delay between endpoints to respect rate limits
                if i < len(unique_endpoints) - 1 and Config.LLM_DELAY_BETWEEN_ANALYSES > 0:
                    print(f"⏱️  Waiting {Config.LLM_DELAY_BETWEEN_ANALYSES}s before next endpoint...")
                    await asyncio.sleep(Config.LLM_DELAY_BETWEEN_ANALYSES)
                
            except Exception as e:
                print(f"⚠️  Error in consolidated analysis for {endpoint_data['path']}: {str(e)}")
                print(f"🔍 Error details: {type(e).__name__}: {str(e)}")
                # Create fallback endpoint
                fallback_endpoint = self.llm_analyzer._create_fallback_endpoint(
                    {'path': endpoint_data['path'], 'method': endpoint_data['method']}, str(e)
                )
                analyzed_endpoints.append(fallback_endpoint)
                print(f"✅ Fallback endpoint created for {endpoint_data['path']}")
        
        print(f"✅ Consolidated analysis completed for all {len(analyzed_endpoints)} endpoints")
        return analyzed_endpoints
    
    def _deduplicate_endpoints_comprehensive(self, scan_results: List[Any]) -> List[Dict[str, Any]]:
        """
        Comprehensive deduplication that ensures truly unique endpoints.
        
        Deduplication strategies:
        1. Normalize parameterized paths (e.g., /users/123 → /users/{id})
        2. Remove duplicate path-method combinations
        3. Canonicalize similar paths (e.g., /users/ vs /users)
        4. Merge endpoints with same functionality but different representations
        """
        unique_endpoints = []
        seen_endpoints = set()
        path_normalization_cache = {}
        
        print(f"🔍 Starting comprehensive deduplication of {len(scan_results)} scan results...")
        
        for result in scan_results:
            # Normalize the path for better deduplication
            normalized_path = self._normalize_endpoint_path(result.path, path_normalization_cache)
            
            # Create a unique key that includes normalized path and method
            endpoint_key = (normalized_path, result.method)
            
            # Skip if we've already processed this normalized endpoint-method combination
            if endpoint_key in seen_endpoints:
                continue
            
            seen_endpoints.add(endpoint_key)
            
            # Convert scan result to endpoint data format
            endpoint_data = {
                'id': f"EP{len(unique_endpoints):03d}",
                'path': result.path,  # Keep original path for display
                'normalized_path': normalized_path,  # Store normalized version
                'method': result.method,
                'methods': [result.method],
                'status_code': result.status_code,
                'status_codes': {result.method: result.status_code},
                'response_time': result.response_time,
                'response_size': len(result.response_body) if result.response_body else 0,
                'headers': result.response_headers,
                'response_body': result.response_body
            }
            
            unique_endpoints.append(endpoint_data)
        
        # Additional deduplication: Merge similar endpoints
        unique_endpoints = self._merge_similar_endpoints(unique_endpoints)
        
        print(f"✅ Deduplication complete: {len(scan_results)} → {len(unique_endpoints)} endpoints")
        
        # Show deduplication summary
        self._show_deduplication_summary(scan_results, unique_endpoints)
        
        return unique_endpoints
    
    def _normalize_endpoint_path(self, path: str, cache: Dict[str, str]) -> str:
        """
        Normalize endpoint paths for better deduplication.
        
        Examples:
        - /users/123 → /users/{id}
        - /books/abc123 → /books/{id}
        - /api/v1/users → /api/v1/users
        - /users/ → /users
        """
        if path in cache:
            return cache[path]
        
        normalized = path
        
        # Remove trailing slashes
        if normalized.endswith('/') and len(normalized) > 1:
            normalized = normalized.rstrip('/')
        
        # Normalize numeric IDs (only if they appear to be actual IDs, not version numbers)
        import re
        
        # Pattern: /something/123 → /something/{id} (but not /v1, /v2, etc.)
        # Only normalize if the previous segment is not a version pattern
        path_parts = normalized.split('/')
        for i in range(1, len(path_parts) - 1):
            if (path_parts[i+1].isdigit() and 
                len(path_parts[i+1]) > 1 and  # Avoid single digits that might be versions
                not path_parts[i].startswith('v') and  # Don't normalize after version segments
                not path_parts[i].isdigit()):  # Don't normalize if previous segment is also numeric
                path_parts[i+1] = '{id}'
        
        normalized = '/'.join(path_parts)
        
        # Normalize UUID-like patterns
        # Pattern: /something/abc123-def456-ghi789-jkl012-mno345 → /something/{uuid}
        normalized = re.sub(r'/([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})(?=/|$)', '/{uuid}', normalized)
        
        # Normalize common parameter patterns (but be more conservative)
        # Only normalize if it looks like a username/parameter, not a static path segment
        # Pattern: /something/username → /something/{username} (but not /something/api)
        for i in range(1, len(path_parts)):
            if (i > 0 and 
                path_parts[i] and 
                not path_parts[i].startswith('v') and  # Don't normalize version numbers
                not path_parts[i] in ['api', 'users', 'books', 'admin', 'auth', 'login', 'register', 'health'] and  # Don't normalize common static segments
                len(path_parts[i]) > 3 and  # Only normalize longer segments (likely parameters)
                not path_parts[i].isdigit() and  # Don't normalize numeric segments
                path_parts[i-1] not in ['v1', 'v2', 'v3']):  # Don't normalize after version segments
                path_parts[i] = '{param}'
        
        normalized = '/'.join(path_parts)
        
        # Cache the result
        cache[path] = normalized
        return normalized
    
    def _merge_similar_endpoints(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Merge endpoints that represent the same functionality but have different representations.
        
        Examples:
        - /users and /users/ (same endpoint, different representation)
        - /api/v1/users and /users (same endpoint, different base path)
        """
        if len(endpoints) <= 1:
            return endpoints
        
        merged = []
        processed = set()
        
        for i, endpoint in enumerate(endpoints):
            if i in processed:
                continue
            
            similar_endpoints = [endpoint]
            processed.add(i)
            
            # Find similar endpoints
            for j, other_endpoint in enumerate(endpoints[i+1:], i+1):
                if j in processed:
                    continue
                
                if self._are_endpoints_similar(endpoint, other_endpoint):
                    similar_endpoints.append(other_endpoint)
                    processed.add(j)
            
            # Merge similar endpoints
            if len(similar_endpoints) > 1:
                merged_endpoint = self._merge_endpoint_group(similar_endpoints)
                merged.append(merged_endpoint)
                print(f"🔄 Merged {len(similar_endpoints)} similar endpoints: {[ep['path'] for ep in similar_endpoints]} → {merged_endpoint['path']}")
            else:
                merged.append(endpoint)
        
        return merged
    
    def _are_endpoints_similar(self, endpoint1: Dict[str, Any], endpoint2: Dict[str, Any]) -> bool:
        """
        Determine if two endpoints represent the same functionality.
        
        Similarity criteria:
        1. Same HTTP method
        2. Similar normalized path
        3. Similar response characteristics
        """
        # Different methods are not similar
        if endpoint1['method'] != endpoint2['method']:
            return False
        
        # Check if normalized paths are similar
        norm1 = endpoint1.get('normalized_path', endpoint1['path'])
        norm2 = endpoint2.get('normalized_path', endpoint2['path'])
        
        # Exact match
        if norm1 == norm2:
            return True
        
        # Check for trailing slash differences
        if norm1.rstrip('/') == norm2.rstrip('/'):
            return True
        
        # Check for base path differences (e.g., /api/v1/users vs /users)
        path1_parts = norm1.strip('/').split('/')
        path2_parts = norm2.strip('/').split('/')
        
        # If one is a subset of the other, they might be similar
        if len(path1_parts) >= 2 and len(path2_parts) >= 2:
            if path1_parts[-2:] == path2_parts[-2:]:  # Same last two segments
                return True
        
        return False
    
    def _merge_endpoint_group(self, endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Merge a group of similar endpoints into a single endpoint.
        """
        if not endpoints:
            return {}
        
        # Use the first endpoint as base
        merged = endpoints[0].copy()
        
        # Merge methods if they differ
        all_methods = set()
        all_status_codes = {}
        all_headers = set()
        
        for endpoint in endpoints:
            all_methods.add(endpoint['method'])
            all_status_codes.update(endpoint.get('status_codes', {}))
            if 'headers' in endpoint:
                all_headers.update(endpoint.get('headers', {}))
        
        # Update merged endpoint
        merged['methods'] = list(all_methods)
        merged['status_codes'] = all_status_codes
        merged['headers'] = list(all_headers)
        
        # Use the shortest path as the canonical path
        shortest_path = min(endpoints, key=lambda x: len(x['path']))
        merged['path'] = shortest_path['path']
        
        # Update ID
        merged['id'] = f"EP{len(merged['id']):03d}"
        
        return merged
    
    def _show_deduplication_summary(self, original_results: List[Any], unique_endpoints: List[Dict[str, Any]]):
        """Show a summary of the deduplication process."""
        print(f"\n📊 Deduplication Summary:")
        print(f"   • Original scan results: {len(original_results)}")
        print(f"   • Unique endpoints after deduplication: {len(unique_endpoints)}")
        print(f"   • Reduction: {len(original_results) - len(unique_endpoints)} endpoints removed")
        print(f"   • Efficiency gain: {len(original_results) / len(unique_endpoints):.1f}x")
        
        # Show some examples of what was deduplicated
        if len(original_results) > len(unique_endpoints):
            print(f"\n🔍 Examples of deduplicated endpoints:")
            
            # Group by normalized path to show duplicates
            path_groups = {}
            for endpoint in unique_endpoints:
                norm_path = endpoint.get('normalized_path', endpoint['path'])
                if norm_path not in path_groups:
                    path_groups[norm_path] = []
                path_groups[norm_path].append(endpoint)
            
            # Show groups with multiple endpoints
            duplicate_groups = {path: endpoints for path, endpoints in path_groups.items() if len(endpoints) > 1}
            
            for i, (norm_path, endpoints) in enumerate(list(duplicate_groups.items())[:3]):  # Show first 3
                print(f"   {i+1}. {norm_path}:")
                for endpoint in endpoints:
                    print(f"      • {endpoint['path']} [{endpoint['method']}]")
            
            if len(duplicate_groups) > 3:
                print(f"      ... and {len(duplicate_groups) - 3} more groups")
    
    def validate_endpoint_uniqueness(self, endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Validate that endpoints are truly unique and provide detailed analysis.
        
        Returns:
            Dict with validation results and any issues found
        """
        validation_result = {
            'total_endpoints': len(endpoints),
            'unique_paths': set(),
            'unique_path_method_combinations': set(),
            'unique_normalized_paths': set(),
            'duplicates_found': [],
            'validation_passed': True,
            'issues': []
        }
        
        print(f"\n🔍 Validating endpoint uniqueness for {len(endpoints)} endpoints...")
        
        for i, endpoint in enumerate(endpoints):
            path = endpoint['path']
            method = endpoint['method']
            normalized_path = endpoint.get('normalized_path', path)
            
            # Check for duplicate paths
            if path in validation_result['unique_paths']:
                validation_result['duplicates_found'].append({
                    'type': 'duplicate_path',
                    'path': path,
                    'index': i
                })
                validation_result['validation_passed'] = False
                validation_result['issues'].append(f"Duplicate path found: {path}")
            else:
                validation_result['unique_paths'].add(path)
            
            # Check for duplicate path-method combinations
            path_method_key = (path, method)
            if path_method_key in validation_result['unique_path_method_combinations']:
                validation_result['duplicates_found'].append({
                    'type': 'duplicate_path_method',
                    'path': path,
                    'method': method,
                    'index': i
                })
                validation_result['validation_passed'] = False
                validation_result['issues'].append(f"Duplicate path-method combination: {path} [{method}]")
            else:
                validation_result['unique_path_method_combinations'].add(path_method_key)
            
            # Check for duplicate normalized paths
            norm_method_key = (normalized_path, method)
            if norm_method_key in validation_result['unique_normalized_paths']:
                validation_result['duplicates_found'].append({
                    'type': 'duplicate_normalized_path_method',
                    'normalized_path': normalized_path,
                    'method': method,
                    'index': i
                })
                validation_result['validation_passed'] = False
                validation_result['issues'].append(f"Duplicate normalized path-method: {normalized_path} [{method}]")
            else:
                validation_result['unique_normalized_paths'].add(norm_method_key)
        
        # Summary
        print(f"✅ Uniqueness validation complete:")
        print(f"   • Total endpoints: {validation_result['total_endpoints']}")
        print(f"   • Unique paths: {len(validation_result['unique_paths'])}")
        print(f"   • Unique path-method combinations: {len(validation_result['unique_path_method_combinations'])}")
        print(f"   • Unique normalized path-method combinations: {len(validation_result['unique_normalized_paths'])}")
        
        if validation_result['duplicates_found']:
            print(f"   ❌ Duplicates found: {len(validation_result['duplicates_found'])}")
            for duplicate in validation_result['duplicates_found'][:5]:  # Show first 5
                print(f"      • {duplicate['type']}: {duplicate.get('path', duplicate.get('normalized_path', 'unknown'))} [{duplicate.get('method', 'unknown')}]")
            if len(validation_result['duplicates_found']) > 5:
                print(f"      ... and {len(validation_result['duplicates_found']) - 5} more duplicates")
        else:
            print(f"   ✅ No duplicates found - all endpoints are truly unique!")
        
        if validation_result['validation_passed']:
            print(f"   🎯 Validation PASSED: All endpoints are unique")
        else:
            print(f"   ❌ Validation FAILED: Found {len(validation_result['duplicates_found'])} duplicate endpoints")
        
        return validation_result
    
    async def _analyze_authentication_mechanisms(self) -> List[AuthenticationMechanism]:
        """Analyze and identify authentication mechanisms."""
        mechanisms = []
        
        # Analyze discovered endpoints to identify auth patterns
        auth_endpoints = []
        for endpoint in self.discovered_endpoints:
            if endpoint.get('authentication_analysis', {}).get('authentication_required', False):
                auth_endpoints.append(endpoint['path'])
        
        # Group by authentication type
        auth_types = {}
        for endpoint in self.discovered_endpoints:
            if endpoint.get('authentication_analysis', {}).get('authentication_required', False):
                auth_type = endpoint.get('authentication_analysis', {}).get('authentication_type', 'unknown')
                if auth_type not in auth_types:
                    auth_types[auth_type] = []
                auth_types[auth_type].append(endpoint['path'])
        
        # Create authentication mechanism objects
        for auth_type, endpoints in auth_types.items():
            mechanism = AuthenticationMechanism(
                type=auth_type,
                endpoints=endpoints,
                token_location="header",  # Default assumption
                header_name="Authorization"  # Default assumption
            )
            mechanisms.append(mechanism)
        
        return mechanisms
    
    def _get_auth_risk_level(self, auth_type: AuthenticationType) -> str:
        """Determine risk level based on authentication type."""
        risk_levels = {
            AuthenticationType.NONE: "Critical",
            AuthenticationType.BASIC: "High",
            AuthenticationType.API_KEY: "Medium",
            AuthenticationType.JWT: "Low",
            AuthenticationType.SESSION: "Low",
            AuthenticationType.OAUTH: "Low"
        }
        return risk_levels.get(auth_type, "Medium")
    
    async def _analyze_api_structure(self) -> APIStructure:
        """Analyze the overall API structure."""
        if not self.discovered_endpoints:
            return APIStructure(base_paths=[], versions=[], common_patterns=[])
        
        # Extract base paths
        base_paths = set()
        versions = set()
        
        for endpoint in self.discovered_endpoints:
            path = endpoint['path']  # New structure uses dictionary access
            # Extract base path (e.g., /users/v1 -> /users)
            if '/' in path:
                parts = path.split('/')
                if len(parts) >= 2:
                    base_path = f"/{parts[1]}"
                    base_paths.add(base_path)
                    
                    # Look for version patterns
                    for part in parts:
                        if part.startswith('v') and part[1:].isdigit():
                            versions.add(part)
        
        # Identify common patterns
        common_patterns = []
        if any('/v' in endpoint['path'] for endpoint in self.discovered_endpoints):
            common_patterns.append("versioned_apis")
        if any(endpoint['path'].endswith('/') for endpoint in self.discovered_endpoints):
            common_patterns.append("trailing_slashes")
        if any('id' in endpoint['path'].lower() for endpoint in self.discovered_endpoints):
            common_patterns.append("id_based_routing")
        
        return APIStructure(
            base_paths=list(base_paths),
            versions=list(versions),
            common_patterns=common_patterns
        )
    
    async def _create_partial_result(self, start_time: float, error: str) -> APIDiscoveryResult:
        """Create a partial result when discovery fails."""
        return APIDiscoveryResult(
            discovery_summary=DiscoverySummary(
                total_endpoints=0,
                discovery_timestamp=datetime.now(timezone.utc).isoformat(),
                target_application="VAmPI",
                base_url=Config.VAMPI_BASE_URL,
                scan_duration=time.time() - start_time
            ),
            discovered_endpoints=[],
            authentication_mechanisms=[],
            api_structure=APIStructure(base_paths=[], versions=[], common_patterns=[]),
            scan_results=[],
            discovery_methods=[],
            error=error
        )
    
    def save_results(self, result: APIDiscoveryResult, output_dir: str = None) -> str:
        """Save discovery results to files."""
        if output_dir is None:
            output_dir = "output"
        
        # Create output directory if it doesn't exist
        Path(output_dir).mkdir(exist_ok=True)
        
        # Generate timestamp for filename
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        
        # Save JSON results with proper structure
        json_file = Path(output_dir) / f"discovery_results_{timestamp}.json"
        
        # Calculate success rate and discovery duration
        total_endpoints = result.discovery_summary.total_endpoints
        successful_analyses = sum(1 for endpoint in result.discovered_endpoints 
                                if endpoint.get('llm_analysis_metadata', {}).get('analysis_method') != 'fallback_analysis')
        success_rate = (successful_analyses / len(result.discovered_endpoints) * 100) if result.discovered_endpoints else 0.0
        
        # Extract API structure from analyzed endpoints
        base_paths = set()
        versions = set()
        common_patterns = []
        architecture_type = "Unknown"
        
        for endpoint in result.discovered_endpoints:
            path = endpoint['path']
            # Extract base path (e.g., /users/v1 -> /users)
            if '/' in path:
                parts = path.split('/')
                if len(parts) >= 2:
                    base_path = f"/{parts[1]}"
                    base_paths.add(base_path)
                    
                    # Look for version patterns
                    for part in parts:
                        if part.startswith('v') and part[1:].isdigit():
                            versions.add(part)
        
        # Identify common patterns
        if any('/v' in endpoint['path'] for endpoint in result.discovered_endpoints):
            common_patterns.append("versioned_apis")
        if any(endpoint['path'].endswith('/') for endpoint in result.discovered_endpoints):
            common_patterns.append("trailing_slashes")
        if any('id' in endpoint['path'].lower() for endpoint in result.discovered_endpoints):
            common_patterns.append("id_based_routing")
        
        # Create the structured output
        structured_output = {
            "discovery_summary": {
                "total_endpoints": result.discovery_summary.total_endpoints,
                "discovery_timestamp": result.discovery_summary.discovery_timestamp,
                "target_application": result.discovery_summary.target_application,
                "base_url": result.discovery_summary.base_url,
                "scan_duration": result.discovery_summary.scan_duration,
                "success_rate": success_rate,
                "discovery_duration": result.discovery_summary.scan_duration
            },
            "discovered_endpoints": result.discovered_endpoints,  # Already in correct structure
            "authentication_mechanisms": [],
            "api_structure": {
                "base_paths": list(base_paths),
                "versions": list(versions),
                "common_patterns": common_patterns,
                "architecture_type": architecture_type,
                "documentation_urls": []
            },
            "scan_results": [],
            "discovery_methods": result.discovery_methods,
            "error": getattr(result, 'error', None)
        }
        
        with open(json_file, 'w') as f:
            json.dump(structured_output, f, indent=2, default=str)
        
        # Save summary
        summary_file = Path(output_dir) / f"discovery_summary_{timestamp}.txt"
        with open(summary_file, 'w') as f:
            f.write(f"API Discovery Results - {timestamp}\n")
            f.write("=" * 50 + "\n\n")
            f.write(f"Total Unique Endpoint Paths: {result.discovery_summary.total_endpoints}\n")
            f.write(f"Total Unique Endpoint-Method Combinations: {len(result.discovered_endpoints)}\n")
            f.write(f"Discovery Time: {result.discovery_summary.discovery_timestamp}\n")
            f.write(f"Target Application: {result.discovery_summary.target_application}\n")
            f.write(f"Base URL: {result.discovery_summary.base_url}\n")
            f.write(f"Scan Duration: {result.discovery_summary.scan_duration:.2f} seconds\n")
            f.write(f"Success Rate: {success_rate:.1f}%\n\n")
            
            # Add API structure information
            f.write("🏗️ API Structure:\n")
            f.write("-" * 20 + "\n")
            f.write(f"Base Paths: {', '.join(base_paths) if base_paths else 'None'}\n")
            f.write(f"Versions: {', '.join(versions) if versions else 'None'}\n")
            f.write(f"Common Patterns: {', '.join(common_patterns) if common_patterns else 'None'}\n")
            f.write(f"Architecture: {architecture_type}\n\n")
            
            if result.discovered_endpoints:
                f.write("Discovered Endpoints (Unique Path-Method Combinations):\n")
                f.write("-" * 50 + "\n")
                for endpoint in result.discovered_endpoints:
                    f.write(f"• {endpoint['path']} ({', '.join(endpoint['methods'])})\n")
                    f.write(f"  Risk Level: {endpoint['risk_assessment']['risk_level']}\n")
                    f.write(f"  Auth Required: {endpoint['authentication_analysis']['authentication_required']}\n\n")
        
        print(f"📁 Results saved to: {output_dir}")
        return str(output_dir)
