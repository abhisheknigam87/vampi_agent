#!/usr/bin/env python3
"""
Main execution script for the API Discovery Agent.
Runs the complete discovery process and saves results.
"""

import asyncio
import sys
import os
from pathlib import Path

# Add current directory to Python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from config import Config
from api_discovery_agent import APIDiscoveryAgent

async def main():
    """Main execution function."""
    print("🔍 VAmPI API Discovery Agent")
    print("=" * 50)
    
    # Validate configuration
    if not Config.validate():
        print("\n❌ Configuration validation failed!")
        print("Please check your .env file and ensure all required variables are set.")
        return
    
    # Print configuration
    Config.print_config()
    
    # Show LLM rate limiting info
    print("\n🤖 LLM API Rate Limiting (10 req/min limit):")
    print(f"   ⏱️  Rate Limit: {Config.LLM_RATE_LIMIT_REQUESTS_PER_SECOND} req/s (10 req/min)")
    print(f"   🚀 Burst Size: {Config.LLM_RATE_LIMIT_BURST_SIZE}")
    print(f"   ⏳ Delay Between Analyses: {Config.LLM_DELAY_BETWEEN_ANALYSES}s")
    print(f"   🔄 Max Retries: {Config.LLM_MAX_RETRIES}")
    print(f"   📈 Retry Delay: {Config.LLM_RETRY_DELAY}s")
    
    try:
        # Create and run the discovery agent
        print("\n🚀 Initializing API Discovery Agent...")
        agent = APIDiscoveryAgent()
        
        # Run discovery
        print("\n🔍 Starting API discovery process...")
        result = await agent.run_discovery()
        
        # Save results
        print("\n💾 Saving discovery results...")
        output_file = agent.save_results(result)
        
        # Print summary
        print("\n" + "=" * 50)
        print("📊 DISCOVERY SUMMARY")
        print("=" * 50)
        print(f"🎯 Target Application: {result.discovery_summary.target_application}")
        print(f"🌐 Base URL: {result.discovery_summary.base_url}")
        print(f"📊 Total Endpoints: {result.discovery_summary.total_endpoints}")
        # Safely handle authentication mechanisms
        auth_count = len(result.authentication_mechanisms) if result.authentication_mechanisms else 0
        print(f"🔐 Authentication Mechanisms: {auth_count}")
        # Safely handle discovery duration and success rate
        duration = result.discovery_summary.discovery_duration or 0.0
        success_rate = result.discovery_summary.success_rate or 0.0
        print(f"⏱️ Discovery Duration: {duration:.2f} seconds")
        print(f"📈 Success Rate: {success_rate:.1f}%")
        
        if result.discovery_summary.total_endpoints > 0:
            print(f"\n🏗️ API Structure:")
            # Safely handle API structure fields
            base_paths = result.api_structure.base_paths or []
            versions = result.api_structure.versions or []
            patterns = result.api_structure.common_patterns or []
            architecture = result.api_structure.architecture_type or "Unknown"
            
            print(f"   Base Paths: {', '.join(base_paths) if base_paths else 'None'}")
            print(f"   Versions: {', '.join(versions) if versions else 'None'}")
            print(f"   Patterns: {', '.join(patterns) if patterns else 'None'}")
            print(f"   Architecture: {architecture}")
        
        print(f"\n💾 Results saved to: {output_file}")
        print("\n✅ API Discovery completed successfully!")
        
        # Check if we met the success criteria
        if result.discovery_summary.total_endpoints >= 9:
            print("🎉 Success Criteria Met: 90%+ endpoint discovery achieved!")
        else:
            print(f"⚠️ Success Criteria: {result.discovery_summary.total_endpoints}/10+ endpoints discovered")
        
    except KeyboardInterrupt:
        print("\n\n⚠️ Discovery interrupted by user")
        return
    except Exception as e:
        print(f"\n❌ Error during discovery: {str(e)}")
        print("Please check the configuration and try again.")
        return

def check_vampi_running():
    """Check if VAmPI is running and accessible."""
    import requests
    
    try:
        response = requests.get(Config.VAMPI_BASE_URL, timeout=5)
        if response.status_code < 400:
            print(f"✅ VAmPI is accessible at {Config.VAMPI_BASE_URL}")
            return True
        else:
            print(f"⚠️ VAmPI responded with status {response.status_code}")
            return False
    except requests.exceptions.RequestException as e:
        print(f"❌ Cannot connect to VAmPI at {Config.VAMPI_BASE_URL}")
        print(f"Error: {str(e)}")
        print("\nPlease ensure VAmPI is running:")
        print("docker run -p 5000:5000 erev0s/vampi")
        return False

if __name__ == "__main__":
    # Check if VAmPI is running
    if not check_vampi_running():
        print("\n❌ VAmPI is not accessible. Please start it first.")
        sys.exit(1)
    
    # Run the discovery agent
    asyncio.run(main())
