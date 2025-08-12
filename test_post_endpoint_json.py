#!/usr/bin/env python3
"""
Test script for POST endpoint analysis with JSON output.
This script analyzes a POST API endpoint using consolidated analysis and outputs JSON results.
"""

# Test Enhanced Consolidated Analysis for POST Endpoint
import asyncio
import json
from llm_analyzer import LLMAnalyzer
from config import Config

async def test_post_endpoint_json():
    """Test enhanced consolidated analysis for a single POST endpoint."""
    
    print("🚀 Testing Enhanced Consolidated Analysis - Single POST Endpoint")
    print("=" * 70)
    
    # Check configuration
    if not Config.GEMINI_API_KEY:
        print("❌ Error: GEMINI_API_KEY not configured")
        print("Please set your Gemini API key in the .env file")
        return None
    
    print("✅ Configuration verified")
    print(f"📊 Expected: 6 analysis types in 1 LLM call")
    print("-" * 50)
    
    # Initialize LLM analyzer
    analyzer = LLMAnalyzer()
    
    # Test endpoint data (POST /users/v1/register)
    endpoint_data = {
        'path': '/users/v1/register',
        'method': 'POST',
        'methods': ['POST'],
        'status_code': 201,
        'status_codes': {'POST': 201},
        'response_time': 250,
        'response_size': 512,
        'headers': {
            'Content-Type': 'application/json',
            'Accept': 'application/json'
        },
        'request_body': '{"username": "newuser123", "email": "newuser@example.com", "password": "SecurePass123!"}',
        'response_body': '{"message": "User created successfully", "user_id": 12345, "status": "active", "created_at": "2025-08-12T15:30:00Z"}'
    }
    
    print(f"🔍 Analyzing endpoint: {endpoint_data['path']} [{endpoint_data['method']}]")
    print(f"📋 Request Body: {endpoint_data['request_body']}")
    print(f"📋 Response: {endpoint_data['response_body']}")
    print("-" * 50)
    
    try:
        # Perform enhanced consolidated analysis (6 analysis types in 1 call)
        result = await analyzer.analyze_endpoint_consolidated(endpoint_data)
        
        print("✅ Enhanced Consolidated Analysis completed successfully!")
        print(f"📊 Analysis Types Included: 6")
        print(f"🧠 LLM Calls Made: 1")
        print(f"⚡ Efficiency: 1_llm_call_equals_6_analysis_types")
        
        # Display comprehensive results
        print("\n📋 Analysis Results Summary:")
        print(f"  • Endpoint ID: {result['id']}")
        print(f"  • Path: {result['path']}")
        print(f"  • Methods: {result['methods']}")
        print(f"  • Endpoint Type: {result['basic_analysis']['endpoint_type']}")
        print(f"  • Business Function: {result['basic_analysis']['business_function']}")
        print(f"  • Data Sensitivity: {result['basic_analysis']['data_sensitivity']}")
        print(f"  • Risk Level: {result['risk_assessment']['risk_level']}")
        print(f"  • Authentication Required: {result['authentication_analysis']['authentication_required']}")
        
        # Display API structure analysis (6th analysis type)
        print(f"\n🏗️  API Structure Analysis (NEW!):")
        print(f"  • Base Paths: {result['api_structure_analysis']['base_paths']}")
        print(f"  • Versions: {result['api_structure_analysis']['versions']}")
        print(f"  • Architecture Type: {result['api_structure_analysis']['architecture_type']}")
        print(f"  • Endpoint Categories: {result['api_structure_analysis']['endpoint_categories']}")
        print(f"  • Versioning Strategy: {result['api_structure_analysis']['versioning_strategy']}")
        print(f"  • API Standards: {result['api_structure_analysis']['api_standards']}")
        print(f"  • Resource Patterns: {result['api_structure_analysis']['resource_patterns']}")
        print(f"  • Security Patterns: {result['api_structure_analysis']['security_patterns']}")
        
        # Create comprehensive output
        output_data = {
            "analysis_timestamp": result['discovery_timestamp'],
            "endpoint_info": {
                "id": result['id'],
                "path": result['path'],
                "methods": result['methods'],
                "discovery_method": result['discovery_method']
            },
            "basic_analysis": result['basic_analysis'],
            "risk_assessment": result['risk_assessment'],
            "authentication_analysis": result['authentication_analysis'],
            "parameter_analysis": result['parameter_analysis'],
            "response_analysis": result['response_analysis'],
            "api_structure_analysis": result['api_structure_analysis'],
            "llm_analysis_metadata": result['llm_analysis_metadata']
        }
        
        # Save to JSON file
        output_file = "output/post_endpoint_analysis.json"
        
        with open(output_file, 'w') as f:
            json.dump(output_data, f, indent=2, default=str)
        
        print(f"\n💾 Comprehensive analysis saved to: {output_file}")
        
        # Display efficiency summary
        print(f"\n⚡ Efficiency Summary:")
        print(f"  • Traditional Approach: 6 LLM calls (1 per analysis type)")
        print(f"  • Enhanced Consolidated: 1 LLM call (6 analysis types)")
        print(f"  • API Usage Reduction: 83.3%")
        print(f"  • Daily Limit Impact: 1 call out of 200 limit")
        
        return result
        
    except Exception as e:
        print(f"❌ Error in enhanced consolidated analysis: {e}")
        import traceback
        traceback.print_exc()
        return None

async def main():
    """Main test function."""
    print("🧪 Enhanced Consolidated Analysis Test - POST Endpoint")
    print("=" * 60)
    
    # Test enhanced consolidated analysis
    result = await test_post_endpoint_json()
    
    if result:
        print("\n🎉 Test completed successfully!")
        print("✅ Enhanced Consolidated Analysis is working with 6 analysis types!")
        print("📁 Check output/post_endpoint_analysis.json for detailed results")
    else:
        print("\n❌ Test failed. Check the error messages above.")

if __name__ == "__main__":
    asyncio.run(main())
