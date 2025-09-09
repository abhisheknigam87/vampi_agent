#!/usr/bin/env python3
"""
Integrated Security Platform - PART B
Combines API Discovery Agent (Assignment 2A) with Security Testing Agent

This platform provides a seamless end-to-end workflow from API discovery
to comprehensive security assessment and professional reporting.
"""

import json
import logging
import time
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional
import os
import sys

# Import our existing PART A components
from api_discovery_agent import APIDiscoveryAgent
from llm_enhanced_security_agent import LLMEnhancedSecurityAgent as SecurityTestingAgent
from config import Config

# Configure logging - Clean format without verbose prefixes
logging.basicConfig(
    level=logging.INFO,
    format='%(message)s',  # Only show the message, no timestamp/level/logger name
    datefmt=''
)
logger = logging.getLogger(__name__)


class IntegratedSecurityPlatform:
    """
    Integrated Security Platform combining discovery and security testing
    
    This platform orchestrates the complete workflow:
    1. API Discovery (PART A)
    2. Security Testing (PART B)
    3. Professional Reporting
    4. End-to-End Integration
    """
    
    def __init__(self, base_url: str = None):
        self.base_url = base_url
        
        # Set base URL from config if not provided
        if base_url is None:
            self.base_url = Config.VAMPI_BASE_URL
        else:
            self.base_url = base_url
            
        # Initialize both agents
        self.discovery_agent = APIDiscoveryAgent()  # No base_url parameter needed
        self.security_agent = SecurityTestingAgent(base_url=self.base_url)
        
        # Platform state
        self.discovery_results = None
        self.security_results = None
        self.workflow_status = "initialized"
        
        logger.info("Integrated Security Platform initialized")
    
    async def run_complete_workflow(self, target_url: str = None) -> Dict[str, Any]:
        """
        Run the complete end-to-end security assessment workflow
        
        Args:
            target_url: Optional target URL override
            
        Returns:
            Complete workflow results including discovery and security assessment
        """
        logger.info("Starting complete security assessment workflow")
        self.workflow_status = "running"
        
        try:
            # Phase 1: API Discovery (PART A)
            logger.info("Phase 1: Running API Discovery")
            discovery_results = await self._run_api_discovery(target_url)
            
            # Phase 2: Security Testing (PART B)
            logger.info("Phase 2: Running Security Testing")
            security_results = await self._run_security_testing(discovery_results)
            
            # Phase 3: Generate Integrated Report
            logger.info("Phase 3: Generating Integrated Report")
            integrated_report = self._generate_integrated_report(discovery_results, security_results)
            
            # Phase 4: Save Results
            logger.info("Phase 4: Saving Results")
            self._save_workflow_results(integrated_report)
            
            self.workflow_status = "completed"
            logger.info("Complete security assessment workflow finished successfully")
            
            return integrated_report
            
        except Exception as e:
            self.workflow_status = "failed"
            logger.error(f"Workflow failed: {e}")
            raise
    
    async def _run_api_discovery(self, target_url: str = None) -> Dict[str, Any]:
        """
        Run API discovery using our existing PART A agent
        
        Args:
            target_url: Optional target URL override
            
        Returns:
            Discovery results from PART A
        """
        try:
            if target_url:
                # Override base URL if provided
                self.discovery_agent.base_url = target_url
                self.base_url = target_url
            
            # Run discovery
            discovery_result = await self.discovery_agent.run_discovery()
            
            # The discovery agent already saves results, so we just need to convert them
            # Convert to dict format for integration
            def safe_convert(obj):
                """Safely convert objects to dict or basic types"""
                if hasattr(obj, 'model_dump'):  # Pydantic v2
                    return obj.model_dump()
                elif hasattr(obj, 'dict'):  # Pydantic v1
                    return obj.dict()
                elif hasattr(obj, '__dict__'):  # Regular objects
                    return obj.__dict__
                elif isinstance(obj, (list, tuple)):
                    return [safe_convert(item) for item in obj]
                elif isinstance(obj, dict):
                    return {k: safe_convert(v) for k, v in obj.items()}
                else:
                    return str(obj)  # Fallback to string representation
            
            discovery_results = {
                'discovered_endpoints': [safe_convert(ep) for ep in discovery_result.discovered_endpoints],
                'discovery_summary': safe_convert(discovery_result.discovery_summary),
                'authentication_mechanisms': [safe_convert(auth) for auth in discovery_result.authentication_mechanisms],
                'api_structure': safe_convert(discovery_result.api_structure),
                'scan_results': safe_convert(discovery_result.scan_results),
                'discovery_methods': discovery_result.discovery_methods
            }
            
            logger.info("API discovery completed. Results converted for integration.")
            self.discovery_results = discovery_results
            
            return discovery_results
            
        except Exception as e:
            logger.error(f"API discovery failed: {e}")
            raise
    
    async def _run_security_testing(self, discovery_results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Run security testing using our PART B agent
        
        Args:
            discovery_results: Results from API discovery
            
        Returns:
            Security testing results
        """
        try:
            # Save discovery results to temporary file for security agent
            temp_discovery_file = "temp_discovery_results.json"
            with open(temp_discovery_file, 'w') as f:
                json.dump(discovery_results, f, indent=2)
            
            # Run security testing
            security_results = await self.security_agent.run_llm_enhanced_testing(temp_discovery_file)
            
            # Clean up temporary file
            if os.path.exists(temp_discovery_file):
                os.remove(temp_discovery_file)
            
            logger.info("Security testing completed successfully")
            self.security_results = security_results
            
            return security_results
            
        except Exception as e:
            logger.error(f"Security testing failed: {e}")
            raise
    
    def _generate_integrated_report(self, discovery_results: Dict[str, Any], 
                                  security_results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate comprehensive integrated report combining both phases
        
        Args:
            discovery_results: Results from API discovery
            security_results: Results from security testing
            
        Returns:
            Integrated security assessment report
        """
        try:
            # Extract key metrics
            total_endpoints = len(discovery_results.get('discovered_endpoints', []))
            vulnerabilities_found = len(security_results.get('vulnerabilities', []))
            
            # Calculate workflow metrics
            workflow_start = discovery_results.get('discovery_summary', {}).get('discovery_timestamp', '')
            workflow_end = datetime.now(timezone.utc).isoformat()
            
            # Generate integrated report
            integrated_report = {
                "workflow_summary": {
                    "platform": "VAmPI Integrated Security Platform",
                    "workflow_start": workflow_start,
                    "workflow_end": workflow_end,
                    "workflow_status": self.workflow_status,
                    "total_endpoints_discovered": total_endpoints,
                    "vulnerabilities_found": vulnerabilities_found,
                    "overall_security_posture": security_results.get('security_assessment', {}).get('overall_risk_score', 'Unknown')
                },
                "discovery_phase": {
                    "phase_name": "API Discovery (PART A)",
                    "discovery_methods": discovery_results.get('discovery_methods', []),
                    "discovery_summary": discovery_results.get('discovery_summary', {}),
                    "api_structure": discovery_results.get('api_structure', {}),
                    "endpoints_discovered": [
                        {
                            "id": ep.get('id', ''),
                            "path": ep.get('path', ''),
                            "methods": ep.get('methods', []),
                            "risk_level": ep.get('risk_assessment', {}).get('risk_level', 'Unknown'),
                            "authentication_required": ep.get('authentication_analysis', {}).get('authentication_required', False)
                        }
                        for ep in discovery_results.get('discovered_endpoints', [])
                    ]
                },
                "security_testing_phase": {
                    "phase_name": "Security Testing (PART B)",
                    "testing_agent": "Security Testing Specialist Agent",
                    "owasp_coverage": list(security_results.get('compliance_mapping', {}).get('owasp_api_top_10', {}).keys()),
                    "security_assessment": security_results.get('security_assessment', {}),
                    "vulnerabilities": security_results.get('vulnerabilities', []),
                    "compliance_mapping": security_results.get('compliance_mapping', {})
                },
                "executive_summary": {
                    "overall_assessment": self._generate_executive_summary(discovery_results, security_results),
                    "key_findings": self._extract_key_findings(security_results),
                    "risk_assessment": self._assess_overall_risk(security_results),
                    "recommendations": self._generate_recommendations(security_results)
                },
                "technical_details": {
                    "discovery_methodology": "Comprehensive API endpoint discovery using multiple strategies",
                    "security_testing_methodology": "OWASP API Top 10 compliance testing with proof-of-concept generation",
                    "testing_coverage": f"Tested {total_endpoints} endpoints across {len(security_results.get('compliance_mapping', {}).get('owasp_api_top_10', {}))} OWASP categories",
                    "vulnerability_details": security_results.get('vulnerabilities', [])
                }
            }
            
            logger.info("Integrated report generated successfully")
            return integrated_report
            
        except Exception as e:
            logger.error(f"Failed to generate integrated report: {e}")
            raise
    
    def _generate_executive_summary(self, discovery_results: Dict[str, Any], 
                                  security_results: Dict[str, Any]) -> str:
        """Generate executive summary for business stakeholders"""
        total_endpoints = len(discovery_results.get('discovered_endpoints', []))
        vulnerabilities_found = len(security_results.get('vulnerabilities', []))
        risk_score = security_results.get('security_assessment', {}).get('overall_risk_score', 'Unknown')
        
        if vulnerabilities_found == 0:
            return f"Security assessment completed successfully. All {total_endpoints} discovered endpoints passed security testing with no vulnerabilities identified. The API demonstrates strong security posture."
        elif vulnerabilities_found <= 3:
            return f"Security assessment identified {vulnerabilities_found} vulnerabilities across {total_endpoints} endpoints. Overall risk level: {risk_score}. Immediate attention recommended for critical findings."
        else:
            return f"Security assessment revealed {vulnerabilities_found} vulnerabilities across {total_endpoints} endpoints. Overall risk level: {risk_score}. Urgent remediation required to address multiple security gaps."
    
    def _extract_key_findings(self, security_results: Dict[str, Any]) -> List[str]:
        """Extract key findings for executive summary"""
        key_findings = []
        vulnerabilities = security_results.get('vulnerabilities', [])
        
        if not vulnerabilities:
            key_findings.append("No security vulnerabilities detected during testing")
            return key_findings
        
        # Group by severity
        high_critical = [v for v in vulnerabilities if v.get('severity') in ['High', 'Critical']]
        medium = [v for v in vulnerabilities if v.get('severity') == 'Medium']
        low = [v for v in vulnerabilities if v.get('severity') == 'Low']
        
        if high_critical:
            key_findings.append(f"{len(high_critical)} high/critical vulnerabilities requiring immediate attention")
        
        if medium:
            key_findings.append(f"{len(medium)} medium-risk vulnerabilities needing prompt remediation")
        
        if low:
            key_findings.append(f"{len(low)} low-risk issues for future consideration")
        
        # Add specific high-impact findings
        for vuln in high_critical[:3]:  # Top 3 most critical
            key_findings.append(f"Critical: {vuln.get('title')} in {vuln.get('endpoint')}")
        
        return key_findings
    
    def _assess_overall_risk(self, security_results: Dict[str, Any]) -> Dict[str, Any]:
        """Assess overall risk posture"""
        vulnerabilities = security_results.get('vulnerabilities', [])
        
        if not vulnerabilities:
            return {
                "risk_level": "Low",
                "risk_description": "No vulnerabilities detected",
                "business_impact": "Minimal",
                "remediation_priority": "None required"
            }
        
        # Count by severity
        severity_counts = {}
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'Unknown')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        # Determine overall risk
        if severity_counts.get('Critical', 0) > 0:
            risk_level = "Critical"
            business_impact = "Severe - Immediate business impact"
            remediation_priority = "Immediate - 24 hours"
        elif severity_counts.get('High', 0) > 2:
            risk_level = "High"
            business_impact = "High - Significant business risk"
            remediation_priority = "Urgent - 72 hours"
        elif severity_counts.get('High', 0) > 0:
            risk_level = "Medium-High"
            business_impact = "Moderate - Some business risk"
            remediation_priority = "High - 1 week"
        elif severity_counts.get('Medium', 0) > 3:
            risk_level = "Medium"
            business_impact = "Low - Limited business risk"
            remediation_priority = "Medium - 2 weeks"
        else:
            risk_level = "Low-Medium"
            business_impact = "Minimal - Low business risk"
            remediation_priority = "Low - 1 month"
        
        return {
            "risk_level": risk_level,
            "risk_description": f"Found {len(vulnerabilities)} vulnerabilities across {len(set(v.get('severity') for v in vulnerabilities))} severity levels",
            "business_impact": business_impact,
            "remediation_priority": remediation_priority,
            "severity_breakdown": severity_counts
        }
    
    def _generate_recommendations(self, security_results: Dict[str, Any]) -> List[str]:
        """Generate actionable recommendations"""
        recommendations = []
        vulnerabilities = security_results.get('vulnerabilities', [])
        
        if not vulnerabilities:
            recommendations.append("Maintain current security practices and continue regular security assessments")
            return recommendations
        
        # General recommendations
        recommendations.append("Implement immediate remediation for all high and critical vulnerabilities")
        recommendations.append("Establish regular security testing schedule (monthly recommended)")
        recommendations.append("Review and update security policies based on findings")
        
        # Specific recommendations based on vulnerability types
        vuln_types = set(v.get('owasp_category', '').split(':')[0] for v in vulnerabilities)
        
        if 'API1' in vuln_types:
            recommendations.append("Implement proper object-level authorization checks across all endpoints")
        
        if 'API2' in vuln_types:
            recommendations.append("Strengthen authentication mechanisms and implement multi-factor authentication")
        
        if 'API3' in vuln_types:
            recommendations.append("Implement data filtering and access controls to prevent sensitive data exposure")
        
        if 'API6' in vuln_types:
            recommendations.append("Implement strict input validation and parameter whitelisting")
        
        if 'API8' in vuln_types:
            recommendations.append("Use parameterized queries and implement comprehensive input validation")
        
        # Compliance recommendations
        recommendations.append("Achieve OWASP API Top 10 compliance through systematic vulnerability remediation")
        recommendations.append("Establish security training program for development teams")
        
        return recommendations
    
    def _save_workflow_results(self, integrated_report: Dict[str, Any]):
        """Save complete workflow results"""
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            
            # Save integrated report
            integrated_file = f"output/integrated_security_report_{timestamp}.json"
            with open(integrated_file, 'w') as f:
                json.dump(integrated_report, f, indent=2)
            
            # Save security results separately
            if self.security_results:
                security_file = f"output/security_assessment_{timestamp}.json"
                with open(security_file, 'w') as f:
                    json.dump(self.security_results, f, indent=2)
            
            # Save discovery results separately
            if self.discovery_results:
                discovery_file = f"output/discovery_results_{timestamp}.json"
                with open(discovery_file, 'w') as f:
                    json.dump(self.discovery_results, f, indent=2)
            
            logger.info(f"Workflow results saved:")
            logger.info(f"  - Integrated Report: {integrated_file}")
            if self.security_results:
                logger.info(f"  - Security Assessment: {security_file}")
            if self.discovery_results:
                logger.info(f"  - Discovery Results: {discovery_file}")
                
        except Exception as e:
            logger.error(f"Failed to save workflow results: {e}")
            raise
    
    def get_workflow_status(self) -> Dict[str, Any]:
        """Get current workflow status"""
        return {
            "status": self.workflow_status,
            "discovery_completed": self.discovery_results is not None,
            "security_testing_completed": self.security_results is not None,
            "total_endpoints": len(self.discovery_results.get('discovered_endpoints', [])) if self.discovery_results else 0,
            "vulnerabilities_found": len(self.security_results.get('vulnerabilities', [])) if self.security_results else 0
        }


async def main():
    """Main entry point for the integrated security platform"""
    print("🚀 VAmPI Integrated Security Platform")
    print("=" * 50)
    print("This platform combines:")
    print("  - API Discovery Agent (Assignment 2A)")
    print("  - Security Testing Agent (Assignment 2B)")
    print("  - End-to-End Security Assessment Workflow")
    print("=" * 50)
    
    try:
        # Initialize platform
        platform = IntegratedSecurityPlatform()
        
        # Run complete workflow
        print("\n🔄 Starting complete security assessment workflow...")
        results = await platform.run_complete_workflow()
        
        # Display summary
        print("\n✅ Workflow completed successfully!")
        print(f"📊 Total endpoints discovered: {results['workflow_summary']['total_endpoints_discovered']}")
        print(f"🔍 Vulnerabilities found: {results['workflow_summary']['vulnerabilities_found']}")
        print(f"⚠️  Overall security posture: {results['workflow_summary']['overall_security_posture']}")
        
        # Display key findings
        print("\n🔑 Key Findings:")
        for finding in results['executive_summary']['key_findings']:
            print(f"  • {finding}")
        
        # Display recommendations
        print("\n💡 Recommendations:")
        for rec in results['executive_summary']['recommendations'][:5]:  # Top 5
            print(f"  • {rec}")
        
        print(f"\n📄 Complete results saved to: output/integrated_security_report_*.json")
        
    except Exception as e:
        print(f"\n❌ Workflow failed: {e}")
        logger.error(f"Main workflow failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
