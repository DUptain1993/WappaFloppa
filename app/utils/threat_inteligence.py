# app/utils/threat_intelligence.py

import requests
import json
import time
import re
from datetime import datetime, timedelta
from app import db
from app.models.target import Target
from app.models.payload import Payload
from app.models.command import Command
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger('threat_intelligence')

# Threat intelligence sources
THREAT_FEEDS = [
    "https://www.abuseipdb.com/api/v2/check? ipAddress={ip}&maxAgeInDays=90",
    "https://virustotal.com/api/v3/ip_addresses/{ip}",
    "https://otx.alienvault.com/api/v1/indicators/ip/{ip}/general",
    "https://threatfox.abuse.ch/api/v1/",
    "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
]

# API keys (should be stored securely in production)
API_KEYS = {
    "abuseipdb": "e2802c6b002094f4cf44e14508a8b5c8a223b2c3eceb66c001b29795da249aa67fc3f3d80afe1c68",
    "virustotal": "536c04004bd69dec8891ea46f1315a495fcb493f607998461ad7ee5c321a08b6",
    "alienvault": "89c9b4666993240d47a72743f3dea5ebf294ae993911609724d2cd8e75a5ba35"
}

def gather_threat_intelligence():
    """Gather threat intelligence from multiple sources"""
    logger.info("Starting threat intelligence gathering process")
    
    try:
        # Update known malicious IPs
        update_malicious_ip_list()
        
        # Analyze targets for vulnerabilities
        analyze_targets()
        
        # Update payload effectiveness based on new intelligence
        update_payload_effectiveness()
        
        logger.info("Threat intelligence gathering completed successfully")
        return True
    except Exception as e:
        logger.error(f"Error during threat intelligence gathering: {str(e)}")
        return False

def update_malicious_ip_list():
    """Update the list of known malicious IPs from various threat feeds"""
    logger.info("Updating malicious IP list")
    
    # Get Feodo Tracker blocklist
    try:
        response = requests.get(THREAT_FEEDS[4])
        if response.status_code == 200:
            ip_list = []
            for line in response.text.splitlines():
                if not line.startswith('#'):
                    ip = line.strip()
                    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip):
                        ip_list.append(ip)
            
            # Store in database or file for later use
            with open('/opt/phantomnet/malicious_ips.txt', 'w') as f:
                f.write('\n'.join(ip_list))
                
            logger.info(f"Updated malicious IP list with {len(ip_list)} entries")
    except Exception as e:
        logger.error(f"Error updating malicious IP list: {str(e)}")

def analyze_targets():
    """Analyze targets for vulnerabilities and security posture"""
    logger.info("Analyzing targets for vulnerabilities")
    
    try:
        # Get all targets from database
        targets = Target.query.all()
        
        for target in targets:
            logger.info(f"Analyzing target: {target.ip_address} ({target.hostname})")
            
            # Check if target is known to be malicious
            is_malicious = check_if_malicious(target.ip_address)
            if is_malicious:
                logger.info(f"Target {target.ip_address} identified as malicious")
                target.notes = (target.notes or "") + "\n[!] Identified as malicious host in threat feeds"
                target.status = "malicious"
            
            # Check for known vulnerabilities based on OS and services
            vulns = identify_vulnerabilities(target)
            if vulns:
                logger.info(f"Found {len(vulns)} vulnerabilities for target {target.ip_address}")
                target.vulnerabilities = json.dumps(vulns)
                target.notes = (target.notes or "") + f"\n[!] Found {len(vulns)} vulnerabilities"
            
            # Update target in database
            db.session.commit()
            
        logger.info("Target analysis completed")
    except Exception as e:
        logger.error(f"Error analyzing targets: {str(e)}")

def check_if_malicious(ip_address):
    """Check if an IP address is listed in threat intelligence feeds"""
    # Check local malicious IP list first
    try:
        with open('/opt/phantomnet/malicious_ips.txt', 'r') as f:
            malicious_ips = f.read().splitlines()
            if ip_address in malicious_ips:
                return True
    except:
        pass
    
    # Check AbuseIPDB
    try:
        response = requests.get(
            THREAT_FEEDS[0].format(ip=ip_address),
            headers={"Key": API_KEYS["abuseipdb"]}
        )
        if response.status_code == 200:
            data = response.json()
            if data.get('data', {}).get('abuseConfidenceScore', 0) > 70:
                return True
    except Exception as e:
        logger.error(f"Error checking AbuseIPDB: {str(e)}")
    
    # Check VirusTotal
    try:
        response = requests.get(
            THREAT_FEEDS[1].format(ip=ip_address),
            headers={"x-apikey": API_KEYS["virustotal"]}
        )
        if response.status_code == 200:
            data = response.json()
            if data.get('data', {}).get('last_analysis_stats', {}).get('malicious', 0) > 3:
                return True
    except Exception as e:
        logger.error(f"Error checking VirusTotal: {str(e)}")
    
    return False

def identify_vulnerabilities(target):
    """Identify potential vulnerabilities based on target information"""
    vulns = []
    
    # Check for common OS vulnerabilities
    os_info = target.os_info.lower()
    if 'windows' in os_info:
        if 'xp' in os_info or '2003' in os_info:
            vulns.append("EternalBlue (MS17-010) - Critical Windows SMB vulnerability")
        if '7' in os_info or '2008' in os_info:
            vulns.append("BlueKeep (CVE-2019-0708) - Remote code execution in RDP")
    
    # Check for common service vulnerabilities
    services = target.services.lower()
    if 'apache' in services:
        vulns.append("Apache Struts vulnerabilities (CVE-2017-5638, CVE-2018-11776)")
    if 'nginx' in services:
        vulns.append("NGINX directory traversal vulnerability (CVE-2013-4547)")
    if 'ssh' in services:
        vulns.append("SSH weak encryption algorithms vulnerability")
    if 'smb' in services or '445' in target.open_ports:
        vulns.append("SMB vulnerabilities (EternalBlue, BlueKeep)")
    if 'rdp' in services or '3389' in target.open_ports:
        vulns.append("RDP vulnerabilities (BlueKeep, CVE-2019-0708)")
    
    # Check for outdated software versions
    if 'apache/2.2' in services or 'nginx/1.4' in services:
        vulns.append("Outdated web server software with known vulnerabilities")
    
    return vulns

def update_payload_effectiveness():
    """Update payload effectiveness based on threat intelligence"""
    logger.info("Updating payload effectiveness")
    
    try:
        # Get all payloads
        payloads = Payload.query.all()
        
        for payload in payloads:
            # Check if payload is still effective based on recent security updates
            if not is_payload_effective(payload):
                payload.notes = (payload.notes or "") + "\n[!] This payload may no longer be effective due to security updates"
                logger.info(f"Payload {payload.name} may no longer be effective")
            
            # Update payload in database
            db.session.commit()
        
        logger.info("Payload effectiveness updated")
    except Exception as e:
        logger.error(f"Error updating payload effectiveness: {str(e)}")

def is_payload_effective(payload):
    """Determine if a payload is still effective based on threat intelligence"""
    # Check if the payload targets a vulnerability that has been patched
    if "eternalblue" in payload.name.lower():
        # Check if EternalBlue is still effective
        return check_eternalblue_effectiveness()
    
    if "bluekeep" in payload.name.lower():
        # Check if BlueKeep is still effective
        return check_bluekeep_effectiveness()
    
    # Default to effective if we don't have specific checks
    return True

def check_eternalblue_effectiveness():
    """Check if EternalBlue exploit is still effective based on threat intelligence"""
    try:
        # Check Microsoft security bulletins
        response = requests.get("https://api.msrc.microsoft.com/cvrf/v2.0/cvrf/monthly")
        if response.status_code == 200:
            data = response.json()
            for vuln in data.get('Vulnerability', []):
                if vuln.get('CVE', '') == 'CVE-2017-0144':  # EternalBlue CVE
                    # Check if the vulnerability is still unpatched in many systems
                    if vuln.get('Threat', [{}])[0].get('ProductID', '') == 'Windows':
                        return False  # If Microsoft reports it's still a threat, it might still work
        
        # Check if EternalBlue is still being used in the wild
        response = requests.get("https://www.shadowserver.org/news/wanna-still-crying/")
        if "EternalBlue" in response.text:
            return True  # If Shadowserver reports it's still active, it might still work
    
        return False
    except Exception as e:
        logger.error(f"Error checking EternalBlue effectiveness: {str(e)}")
        return True  # Assume effective if we can't check

def check_bluekeep_effectiveness():
    """Check if BlueKeep exploit is still effective based on threat intelligence"""
    try:
        # Check Microsoft security bulletins
        response = requests.get("https://api.msrc.microsoft.com/cvrf/v2.0/cvrf/CVE-2019-0708")
        if response.status_code == 200:
            data = response.json()
            if data.get('Impact', {}).get('Description', {}).get('Value', '').lower() == 'critical':
                return True  # If Microsoft still rates it as critical, it might still work
        
        # Check if BlueKeep is still being used in the wild
        response = requests.get("https://www.cisa.gov/uscert/ncas/current-activity/2023/09/15/active-exploitation-bluekeep-vulnerability")
        if "BlueKeep" in response.text:
            return True  # If CISA reports it's still being exploited, it's likely still effective
    
        return False
    except Exception as e:
        logger.error(f"Error checking BlueKeep effectiveness: {str(e)}")
        return True  # Assume effective if we can't check

def monitor_threat_landscape():
    """Monitor the threat landscape for new vulnerabilities and techniques"""
    logger.info("Monitoring threat landscape for new vulnerabilities")
    
    try:
        # Check for new vulnerabilities in the NVD
        nvd_response = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20")
        if nvd_response.status_code == 200:
            nvd_data = nvd_response.json()
            new_vulns = []
            
            for vuln in nvd_data.get('vulnerabilities', []):
                cve = vuln.get('cve', {})
                published_date = cve.get('published', '')
                if published_date:
                    published = datetime.fromisoformat(published_date.replace('Z', '+00:00'))
                    if datetime.now() - published < timedelta(days=7):
                        new_vulns.append({
                            'id': cve.get('id', ''),
                            'description': cve.get('descriptions', [{}])[0].get('value', ''),
                            'cvss_score': cve.get('metrics', {}).get('cvssMetricV31', [{}])[0].get('cvssData', {}).get('baseScore', 0)
                        })
            
            if new_vulns:
                logger.info(f"Found {len(new_vulns)} new vulnerabilities in the last 7 days")
                process_new_vulnerabilities(new_vulns)
        
        # Check for new threat actor TTPs
        mitre_response = requests.get("https://attack.mitre.org/resources/updates/")
        if "new techniques" in mitre_response.text.lower():
            logger.info("New MITRE ATT&CK techniques detected")
            process_new_ttps()
        
        return True
    except Exception as e:
        logger.error(f"Error monitoring threat landscape: {str(e)}")
        return False

def process_new_vulnerabilities(vulnerabilities):
    """Process newly discovered vulnerabilities for potential exploitation"""
    high_impact_vulns = [v for v in vulnerabilities if v['cvss_score'] >= 7.0]
    
    if high_impact_vulns:
        logger.info(f"Found {len(high_impact_vulns)} high-impact vulnerabilities")
        
        # Create new payloads for high-impact vulnerabilities
        for vuln in high_impact_vulns:
            create_payload_for_vulnerability(vuln)
        
        # Update targeting strategy based on new vulnerabilities
        update_targeting_strategy(high_impact_vulns)

def create_payload_for_vulnerability(vulnerability):
    """Create a new payload for a recently discovered vulnerability"""
    logger.info(f"Creating payload for vulnerability: {vulnerability['id']}")
    
    # This would normally involve complex exploit development
    # For this example, we'll just create a placeholder payload
    
    try:
        # Check if payload already exists
        existing = Payload.query.filter(Payload.name.ilike(f"%{vulnerability['id']}%")).first()
        if existing:
            return
        
        # Create new payload
        new_payload = Payload(
            id=f"payload-{vulnerability['id'].lower().replace('cve-', '')}",
            name=f"Exploit for {vulnerability['id']}",
            payload_type="exploit",
            platform="windows",  # This would be determined from the vulnerability
            architecture="x64",  # This would be determined from the vulnerability
            payload_data=b"PLACEHOLDER_EXPLOIT_DATA",
            encryption_key="PLACEHOLDER_KEY",
            notes=f"Automatically generated from CVE {vulnerability['id']}"
        )
        
        db.session.add(new_payload)
        db.session.commit()
        
        logger.info(f"Created new payload for {vulnerability['id']}")
    except Exception as e:
        logger.error(f"Error creating payload for {vulnerability['id']}: {str(e)}")

def update_targeting_strategy(vulnerabilities):
    """Update targeting strategy based on new vulnerabilities"""
    logger.info("Updating targeting strategy based on new vulnerabilities")
    
    try:
        # Identify targets that might be vulnerable to the new vulnerabilities
        for vuln in vulnerabilities:
            # This is a simplified example - in reality this would be more complex
            if "windows" in vuln['description'].lower():
                targets = Target.query.filter(Target.os_info.ilike("%windows%")).all()
                for target in targets:
                    # Create a task to exploit this vulnerability on the target
                    create_exploit_task(target.id, vuln['id'])
        
        logger.info("Targeting strategy updated")
    except Exception as e:
        logger.error(f"Error updating targeting strategy: {str(e)}")

def create_exploit_task(target_id, vulnerability_id):
    """Create a task to exploit a vulnerability on a target"""
    logger.info(f"Creating exploit task for target {target_id} and vulnerability {vulnerability_id}")
    
    try:
        # Find a suitable payload for this vulnerability
        payload = Payload.query.filter(Payload.name.ilike(f"%{vulnerability_id}%")).first()
        if not payload:
            logger.warning(f"No payload found for vulnerability {vulnerability_id}")
            return
        
        # Create the task
        new_task = Command(
            id=f"task-{vulnerability_id.lower().replace('cve-', '')}-{target_id[:4]}",
            bot_id=target_id,
            command="exploit",
            args=json.dumps({
                "vulnerability": vulnerability_id,
                "payload_id": payload.id
            }),
            status="pending"
        )
        
        db.session.add(new_task)
        db.session.commit()
        
        logger.info(f"Created exploit task for {vulnerability_id} on target {target_id}")
    except Exception as e:
        logger.error(f"Error creating exploit task: {str(e)}")

def run_threat_intelligence_monitor():
    """Run the threat intelligence monitor continuously"""
    logger.info("Starting threat intelligence monitor")
    
    while True:
        try:
            # Gather threat intelligence
            gather_threat_intelligence()
            
            # Monitor threat landscape
            monitor_threat_landscape()
            
            # Sleep for 24 hours before next check
            logger.info("Threat intelligence monitor sleeping for 24 hours")
            time.sleep(86400)  # 24 hours
        except Exception as e:
            logger.error(f"Error in threat intelligence monitor: {str(e)}")
            time.sleep(3600)  # If error, sleep for 1 hour before retrying

if __name__ == "__main__":
    # For testing purposes
    logger.info("Running threat intelligence module directly for testing")
    gather_threat_intelligence()
    monitor_threat_landscape()
