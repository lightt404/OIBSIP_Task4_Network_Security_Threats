#!/usr/bin/env python3

import subprocess
import re
import json
import sqlite3
import threading
import time
from datetime import datetime
from collections import defaultdict

from flask import Flask, jsonify, request, render_template_string
from flask_cors import CORS

# [Keep the same WiFiSecuritySuiteUltimate class - no changes needed]
class WiFiSecuritySuiteUltimate:
    def __init__(self, db_path="wifi_security.db"):
        self.db_path = db_path
        self.init_database()
        self.settings = {
            'auto_disconnect': False,
            'auto_firewall': False,
            'dns_check': True,
            'scan_interval': 30,
            'risk_threshold': 60,
            'active_tests': True,
            'notifications': True,
            'dark_mode': False,
            'auto_scan': False,
            'sound_alerts': True
        }
        self.monitoring_active = False
        self.alerts = []
        self.scan_results = {}
        self.scan_history = []
        
        self.suspicious_patterns = [
            'free', 'public', 'open', 'guest', 'wifi', 'internet',
            'hotspot', 'airport', 'starbucks', 'mcdonalds', 'hotel',
            'test', 'admin', 'default', 'netgear', 'linksys'
        ]
        
        self.vendor_db = {
            '00:1A:11': 'Google', '00:50:F2': 'Microsoft',
            '00:25:00': 'Apple', '00:24:D7': 'Intel',
            'DC:A6:32': 'Raspberry Pi', '00:0C:29': 'VMware',
            'B8:27:EB': 'Raspberry Pi', '00:1B:63': 'Apple',
            '00:03:93': 'Apple', '00:0D:93': 'Apple',
            '00:26:BB': 'D-Link', '00:1E:58': 'TP-Link',
            '00:18:E7': 'Netgear', '00:14:BF': 'Cisco',
            '00:1D:7E': 'Cisco', '00:23:69': 'Linksys'
        }
        print("✅ WiFi Security Suite initialized")
    
    def init_database(self):
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        c.execute("""CREATE TABLE IF NOT EXISTS networks
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      ssid TEXT, bssid TEXT, security TEXT,
                      signal INTEGER, channel INTEGER, vendor TEXT,
                      risk_score INTEGER, first_seen TIMESTAMP,
                      last_seen TIMESTAMP, times_seen INTEGER DEFAULT 1)""")
        c.execute("""CREATE TABLE IF NOT EXISTS alerts
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      timestamp TIMESTAMP, alert_type TEXT,
                      severity TEXT, network TEXT, details TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS scan_history
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      timestamp TIMESTAMP, networks_found INTEGER,
                      threats_detected INTEGER)""")
        conn.commit()
        conn.close()
    
    def scan_networks_netsh(self):
        try:
            print("\n🔍 Scanning WiFi networks...")
            result = subprocess.run(
                ['netsh', 'wlan', 'show', 'networks', 'mode=Bssid'],
                capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=30
            )
            
            if not result.stdout:
                return {}
            
            networks = {}
            lines = result.stdout.split('\n')
            current_ssid = None
            current_data = {}
            
            for line in lines:
                line = line.strip()
                
                if line.startswith('SSID') and ':' in line and 'BSSID' not in line:
                    if current_ssid and 'bssid' in current_data:
                        network_key = f"{current_ssid}_{current_data['bssid']}"
                        networks[network_key] = current_data.copy()
                    
                    parts = line.split(':', 1)
                    if len(parts) > 1:
                        ssid = parts[1].strip()
                        current_ssid = ssid if ssid else '(Hidden)'
                        current_data = {
                            'ssid': current_ssid,
                            'security': 'Unknown',
                            'signal': 0,
                            'channel': '',
                            'vendor': 'Unknown'
                        }
                
                elif current_ssid:
                    if 'Authentication' in line and ':' in line:
                        parts = line.split(':', 1)
                        if len(parts) > 1:
                            current_data['security'] = parts[1].strip()
                    
                    elif 'Encryption' in line and ':' in line:
                        parts = line.split(':', 1)
                        if len(parts) > 1:
                            encryption = parts[1].strip()
                            if current_data.get('security') != 'Unknown':
                                current_data['security'] += f" / {encryption}"
                    
                    elif line.startswith('BSSID'):
                        bssid_match = re.search(r'([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}', line)
                        if bssid_match:
                            bssid = bssid_match.group(0).replace('-', ':').upper()
                            current_data['bssid'] = bssid
                            current_data['vendor'] = self.get_vendor(bssid)
                    
                    elif 'Signal' in line and '%' in line:
                        parts = line.split(':', 1)
                        if len(parts) > 1:
                            signal_str = parts[1].strip().replace('%', '').strip()
                            try:
                                current_data['signal'] = int(signal_str)
                            except:
                                pass
                    
                    elif 'Channel' in line:
                        parts = line.split(':', 1)
                        if len(parts) > 1:
                            current_data['channel'] = parts[1].strip()
            
            if current_ssid and 'bssid' in current_data:
                network_key = f"{current_ssid}_{current_data['bssid']}"
                networks[network_key] = current_data.copy()
            
            print(f"✅ Found {len(networks)} networks")
            return networks
        except Exception as e:
            print(f"❌ Scan error: {e}")
            return {}
    
    def scan_networks(self):
        networks = self.scan_networks_netsh()
        for net_key, data in networks.items():
            data['risks'] = []
            data['recommendations'] = []
            data['risk_score'] = self.calculate_risk_score(data['ssid'], data)
            data['risk_level'] = self.get_risk_level(data['risk_score'])
            self.store_network(data['ssid'], data)
        self.scan_results = networks
        self.store_scan_history(len(networks))
        self.scan_history.append({
            'timestamp': datetime.now().isoformat(),
            'count': len(networks),
            'threats': sum(1 for n in networks.values() if n['risk_level'] in ['High', 'Critical'])
        })
        if len(self.scan_history) > 50:
            self.scan_history = self.scan_history[-50:]
        return networks
    
    def get_vendor(self, bssid):
        if not bssid:
            return 'Unknown'
        mac_prefix = ':'.join(bssid.split(':')[:3]).upper()
        return self.vendor_db.get(mac_prefix, 'Unknown')
    
    def calculate_risk_score(self, ssid, data):
        score = 0
        security = data.get('security', '').upper()
        
        if 'OPEN' in security or not security or security == 'UNKNOWN':
            score += 45
            data['risks'].append('⚠️ Open network - No encryption')
            data['recommendations'].append('Never connect without VPN')
        elif 'WEP' in security:
            score += 40
            data['risks'].append('🔓 WEP encryption (crackable)')
            data['recommendations'].append('DO NOT CONNECT')
        elif 'WPA ' in security and 'WPA2' not in security:
            score += 25
            data['risks'].append('🔒 Outdated WPA')
            data['recommendations'].append('Use VPN')
        
        if any(p in ssid.lower() for p in self.suspicious_patterns):
            score += 20
            data['risks'].append('🎣 Suspicious name')
        
        if 'hidden' in ssid.lower() or ssid == '(Hidden)':
            score += 15
            data['risks'].append('👻 Hidden SSID')
        
        signal = data.get('signal', 0)
        if signal > 90:
            score += 15
            data['risks'].append('📡 Extremely strong signal')
        
        if data.get('vendor') == 'Unknown':
            score += 10
            data['risks'].append('❓ Unknown vendor')
        
        return min(score, 100)
    
    def get_risk_level(self, score):
        if score >= 75: return 'Critical'
        elif score >= 55: return 'High'
        elif score >= 35: return 'Medium'
        elif score >= 15: return 'Low'
        else: return 'Minimal'
    
    def detect_evil_twins(self):
        evil_twins = []
        ssid_groups = defaultdict(list)
        for net_key, data in self.scan_results.items():
            ssid = data['ssid']
            if ssid != '(Hidden)':
                ssid_groups[ssid].append(data)
        for ssid, networks in ssid_groups.items():
            if len(networks) > 1:
                vendors = set(n.get('vendor', 'Unknown') for n in networks)
                if len(vendors) > 1 and 'Unknown' not in vendors:
                    evil_twins.append({
                        'ssid': ssid,
                        'reason': f'Multiple vendors: {", ".join(vendors)}',
                        'networks': networks,
                        'severity': 'Critical',
                        'count': len(networks)
                    })
                    self.add_alert('evil_twin', 'Critical', ssid, f'EVIL TWIN: {len(networks)} APs!')
        return evil_twins
    
    def check_dns_hijacking(self):
        try:
            import socket
            test_domains = [
                ('google.com', ['142.250.', '172.217.', '216.58.', '142.251.']),
                ('cloudflare.com', ['104.16.', '104.17.', '172.64.']),
            ]
            hijacked = False
            suspicious = []
            normal = []
            for domain, expected in test_domains:
                try:
                    ip = socket.gethostbyname(domain)
                    if not any(ip.startswith(p) for p in expected):
                        hijacked = True
                        suspicious.append(f"⚠️ {domain} → {ip}")
                    else:
                        normal.append(f"✅ {domain} → {ip}")
                except:
                    pass
            if hijacked:
                self.add_alert('dns_hijacking', 'Critical', 'Current', 'DNS HIJACKING!')
            return {'safe': not hijacked, 'suspicious': suspicious, 'normal': normal}
        except:
            return {'safe': True, 'details': ['Check failed']}
    
    def check_ssl_stripping(self):
        try:
            import urllib.request
            import ssl
            for url in ['https://google.com']:
                try:
                    context = ssl.create_default_context()
                    response = urllib.request.urlopen(url, context=context, timeout=5)
                    if response.geturl().startswith('http://'):
                        return {'detected': True}
                except ssl.SSLError:
                    return {'detected': True}
            return {'detected': False, 'message': 'SSL secure'}
        except:
            return {'detected': False}
    
    def check_vpn_status(self):
        try:
            result = subprocess.run(['ipconfig', '/all'], capture_output=True, text=True)
            vpn_indicators = ['VPN', 'TAP', 'TUN', 'OpenVPN', 'WireGuard']
            vpn_active = any(indicator in result.stdout for indicator in vpn_indicators)
            return {'active': vpn_active, 'message': 'VPN active' if vpn_active else 'No VPN detected'}
        except:
            return {'active': False, 'error': 'Check failed'}
    
    def get_network_performance(self):
        try:
            result = subprocess.run(['ping', '-n', '4', '8.8.8.8'], 
                                  capture_output=True, text=True, timeout=15)
            avg_match = re.search(r'Average = (\d+)ms', result.stdout)
            loss_match = re.search(r'\((\d+)% loss\)', result.stdout)
            avg_ping = int(avg_match.group(1)) if avg_match else None
            packet_loss = int(loss_match.group(1)) if loss_match else None
            quality = 'Excellent'
            if avg_ping:
                if avg_ping > 200: quality = 'Poor'
                elif avg_ping > 100: quality = 'Fair'
                elif avg_ping > 50: quality = 'Good'
            return {
                'avg_ping': avg_ping,
                'packet_loss': packet_loss,
                'quality': quality,
                'timestamp': datetime.now().isoformat()
            }
        except:
            return {'error': 'Test failed'}
    
    def get_bandwidth_estimate(self):
        try:
            result = subprocess.run(['ping', '-n', '10', '-l', '1400', '8.8.8.8'],
                                  capture_output=True, text=True, timeout=15)
            avg_match = re.search(r'Average = (\d+)ms', result.stdout)
            if avg_match:
                avg_ping = int(avg_match.group(1))
                estimated_mbps = max(1, int(100 / (avg_ping / 10)))
                return {'estimated_mbps': estimated_mbps, 'message': f'~{estimated_mbps} Mbps'}
            return {'error': 'Failed'}
        except:
            return {'error': 'Failed'}
    
    def apply_firewall_rules(self, network_ssid):
        try:
            rules_applied = 0
            ports = [('23', 'TCP', 'Telnet'), ('445', 'TCP', 'SMB'), ('139', 'TCP', 'NetBIOS')]
            for port, protocol, name in ports:
                try:
                    rule_name = f"WiFiSec_{name}_{port}"
                    subprocess.run(f'netsh advfirewall firewall delete rule name="{rule_name}"',
                                 shell=True, capture_output=True)
                    result = subprocess.run(
                        f'netsh advfirewall firewall add rule name="{rule_name}" '
                        f'dir=in action=block protocol={protocol} localport={port}',
                        shell=True, capture_output=True, text=True
                    )
                    if 'Ok' in result.stdout:
                        rules_applied += 1
                except:
                    pass
            self.add_alert('firewall', 'Info', network_ssid, f'Applied {rules_applied} rules')
            return {'success': True, 'rules_applied': rules_applied}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def auto_disconnect(self, network_ssid):
        try:
            subprocess.run(['netsh', 'wlan', 'disconnect'], capture_output=True)
            self.add_alert('auto_disconnect', 'Warning', network_ssid, 'Auto-disconnected')
            return {'success': True}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def get_connected_network(self):
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'],
                                  capture_output=True, text=True, encoding='utf-8', errors='ignore')
            info = {}
            for line in result.stdout.split('\n'):
                if 'SSID' in line and 'BSSID' not in line:
                    parts = line.split(':', 1)
                    if len(parts) > 1:
                        info['ssid'] = parts[1].strip()
                elif 'Signal' in line:
                    parts = line.split(':', 1)
                    if len(parts) > 1:
                        info['signal'] = parts[1].strip()
            return info
        except:
            return {}
    
    def continuous_monitoring(self, interval=None):
        if interval is None:
            interval = self.settings['scan_interval']
        self.monitoring_active = True
        previous = set()
        while self.monitoring_active:
            try:
                networks = self.scan_networks()
                current = set(n['ssid'] for n in networks.values())
                new = current - previous
                if new:
                    for ssid in new:
                        matching = [n for n in networks.values() if n['ssid'] == ssid]
                        if matching and matching[0]['risk_level'] in ['High', 'Critical']:
                            self.add_alert('new_threat', matching[0]['risk_level'], ssid, 'New threat')
                self.detect_evil_twins()
                previous = current
                time.sleep(interval)
            except:
                time.sleep(interval)
    
    def store_network(self, ssid, data):
        try:
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            bssid = data.get('bssid', '')
            if not bssid:
                conn.close()
                return
            c.execute("SELECT id, times_seen FROM networks WHERE bssid=?", (bssid,))
            result = c.fetchone()
            timestamp = datetime.now()
            if result:
                c.execute("UPDATE networks SET last_seen=?, times_seen=? WHERE id=?",
                         (timestamp, result[1] + 1, result[0]))
            else:
                c.execute("""INSERT INTO networks (ssid, bssid, security, signal, channel, 
                            vendor, risk_score, first_seen, last_seen)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                         (ssid, bssid, data.get('security', ''), data.get('signal', 0),
                          data.get('channel', ''), data.get('vendor', ''), 
                          data['risk_score'], timestamp, timestamp))
            conn.commit()
            conn.close()
        except:
            pass
    
    def add_alert(self, alert_type, severity, network, details):
        alert = {
            'timestamp': datetime.now().isoformat(),
            'type': alert_type,
            'severity': severity,
            'network': network,
            'details': details
        }
        self.alerts.append(alert)
        try:
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            c.execute("""INSERT INTO alerts (timestamp, alert_type, severity, network, details)
                        VALUES (?, ?, ?, ?, ?)""",
                     (alert['timestamp'], alert_type, severity, network, details))
            conn.commit()
            conn.close()
        except:
            pass
    
    def store_scan_history(self, networks_found):
        try:
            threats = sum(1 for n in self.scan_results.values()
                         if n['risk_level'] in ['High', 'Critical'])
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            c.execute("""INSERT INTO scan_history (timestamp, networks_found, threats_detected)
                        VALUES (?, ?, ?)""", (datetime.now(), networks_found, threats))
            conn.commit()
            conn.close()
        except:
            pass
    
    def get_statistics(self):
        try:
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            c.execute("SELECT COUNT(*) FROM networks")
            total_networks = c.fetchone()[0]
            c.execute("SELECT COUNT(*) FROM alerts")
            total_alerts = c.fetchone()[0]
            current = {
                'total': len(self.scan_results),
                'critical': sum(1 for n in self.scan_results.values() if n['risk_level'] == 'Critical'),
                'high': sum(1 for n in self.scan_results.values() if n['risk_level'] == 'High'),
                'medium': sum(1 for n in self.scan_results.values() if n['risk_level'] == 'Medium'),
                'low': sum(1 for n in self.scan_results.values() if n['risk_level'] == 'Low'),
                'minimal': sum(1 for n in self.scan_results.values() if n['risk_level'] == 'Minimal')
            }
            conn.close()
            return {
                'total_networks_seen': total_networks,
                'total_alerts': total_alerts,
                'current_scan': current,
                'monitoring_active': self.monitoring_active,
                'scan_history': self.scan_history[-20:]
            }
        except:
            return {
                'total_networks_seen': 0,
                'total_alerts': 0,
                'current_scan': {'total': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'minimal': 0},
                'monitoring_active': False,
                'scan_history': []
            }
    
    def generate_report(self):
        return {
            'timestamp': datetime.now().isoformat(),
            'statistics': self.get_statistics(),
            'networks': [{'key': k, **v} for k, v in self.scan_results.items()],
            'evil_twins': self.detect_evil_twins(),
            'alerts': self.alerts[-100:],
            'vpn_status': self.check_vpn_status(),
            'connected_network': self.get_connected_network()
        }


# Professional HTML Template with Clean Design
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WiFi Security Suite - Professional</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap');
        
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        :root {
            --primary: #2563eb;
            --primary-dark: #1e40af;
            --success: #10b981;
            --warning: #f59e0b;
            --danger: #ef4444;
            --critical: #dc2626;
            --info: #3b82f6;
            --dark: #1e293b;
            --gray-50: #f8fafc;
            --gray-100: #f1f5f9;
            --gray-200: #e2e8f0;
            --gray-300: #cbd5e1;
            --gray-600: #475569;
            --gray-700: #334155;
            --gray-900: #0f172a;
        }

        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            background: var(--gray-50);
            min-height: 100vh;
            color: var(--dark);
            line-height: 1.6;
        }

        .container {
            max-width: 1400px;
            margin: 0 auto;
            padding: 20px;
        }

        /* Professional Header */
        header {
            background: linear-gradient(135deg, #1e293b 0%, #334155 100%);
            color: white;
            padding: 40px;
            border-radius: 16px;
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.08);
            margin-bottom: 30px;
            position: relative;
            overflow: hidden;
        }

        header::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 3px;
            background: linear-gradient(90deg, var(--primary), var(--success), var(--primary));
        }

        header h1 {
            font-size: 2.2em;
            font-weight: 800;
            margin-bottom: 8px;
            letter-spacing: -0.5px;
        }

        header p {
            font-size: 1.05em;
            opacity: 0.9;
            font-weight: 400;
        }

        .header-badge {
            display: inline-block;
            background: rgba(37, 99, 235, 0.2);
            color: #60a5fa;
            padding: 6px 16px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: 600;
            margin-top: 12px;
            border: 1px solid rgba(96, 165, 250, 0.3);
        }

        /* Dark Mode Toggle */
        .theme-toggle {
            position: fixed;
            top: 20px;
            right: 20px;
            z-index: 1000;
            background: white;
            border: 1px solid var(--gray-200);
            border-radius: 12px;
            padding: 12px 18px;
            cursor: pointer;
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.08);
            transition: all 0.3s ease;
        }

        .theme-toggle:hover {
            transform: translateY(-2px);
            box-shadow: 0 6px 16px rgba(0, 0, 0, 0.12);
        }

        /* Clean Tabs */
        .tabs {
            display: flex;
            gap: 8px;
            margin-bottom: 24px;
            background: white;
            padding: 8px;
            border-radius: 12px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.04);
            border: 1px solid var(--gray-200);
        }

        .tab {
            background: transparent;
            padding: 12px 24px;
            border-radius: 8px;
            cursor: pointer;
            font-weight: 600;
            color: var(--gray-600);
            transition: all 0.2s ease;
            border: none;
            font-size: 0.95em;
        }

        .tab:hover {
            background: var(--gray-100);
            color: var(--gray-900);
        }

        .tab.active {
            background: var(--primary);
            color: white;
            box-shadow: 0 2px 8px rgba(37, 99, 235, 0.25);
        }

        .tab-content {
            display: none;
            animation: fadeIn 0.3s ease;
        }

        .tab-content.active {
            display: block;
        }

        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(10px); }
            to { opacity: 1; transform: translateY(0); }
        }

        /* Professional Cards */
        .card {
            background: white;
            padding: 28px;
            border-radius: 12px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.04);
            border: 1px solid var(--gray-200);
            margin-bottom: 24px;
            transition: all 0.3s ease;
        }

        .card:hover {
            box-shadow: 0 4px 16px rgba(0, 0, 0, 0.08);
        }

        .card h2 {
            color: var(--gray-900);
            margin-bottom: 20px;
            font-weight: 700;
            font-size: 1.4em;
            display: flex;
            align-items: center;
            gap: 12px;
        }

        .card h2 i {
            color: var(--primary);
        }

        /* Control Buttons */
        .control-buttons {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 12px;
            margin-bottom: 20px;
        }

        .btn {
            padding: 14px 24px;
            border: none;
            border-radius: 10px;
            font-size: 0.95em;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.2s ease;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 10px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.08);
        }

        .btn:hover {
            transform: translateY(-2px);
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.12);
        }

        .btn:active {
            transform: translateY(0);
        }

        .btn-primary { background: var(--primary); color: white; }
        .btn-success { background: var(--success); color: white; }
        .btn-danger { background: var(--danger); color: white; }
        .btn-warning { background: var(--warning); color: white; }
        .btn-info { background: var(--info); color: white; }

        /* Professional Stats Grid */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 16px;
            margin-bottom: 28px;
        }

        .stat-card {
            background: white;
            padding: 24px;
            border-radius: 12px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.04);
            border: 1px solid var(--gray-200);
            text-align: center;
            transition: all 0.3s ease;
        }

        .stat-card:hover {
            transform: translateY(-4px);
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.08);
        }

        .stat-icon {
            font-size: 2em;
            margin-bottom: 12px;
        }

        .stat-value {
            font-size: 2.8em;
            font-weight: 800;
            margin: 12px 0;
            line-height: 1;
        }

        .stat-label {
            color: var(--gray-600);
            font-size: 0.9em;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .stat-card.critical .stat-value { color: var(--critical); }
        .stat-card.critical .stat-icon { color: var(--critical); }
        .stat-card.high .stat-value { color: var(--warning); }
        .stat-card.high .stat-icon { color: var(--warning); }
        .stat-card.medium .stat-value { color: #eab308; }
        .stat-card.medium .stat-icon { color: #eab308; }
        .stat-card.low .stat-value { color: var(--info); }
        .stat-card.low .stat-icon { color: var(--info); }
        .stat-card.minimal .stat-value { color: var(--success); }
        .stat-card.minimal .stat-icon { color: var(--success); }
        .stat-card.total .stat-value { color: var(--primary); }
        .stat-card.total .stat-icon { color: var(--primary); }

        /* Search Bar */
        .search-container {
            margin-bottom: 20px;
        }

        .search-bar {
            width: 100%;
            padding: 14px 20px;
            border: 2px solid var(--gray-200);
            border-radius: 10px;
            font-size: 1em;
            transition: all 0.3s ease;
            background: white;
        }

        .search-bar:focus {
            outline: none;
            border-color: var(--primary);
            box-shadow: 0 0 0 4px rgba(37, 99, 235, 0.1);
        }

        /* Network Cards */
        .network-card {
            background: white;
            padding: 28px;
            border-radius: 12px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.04);
            border: 1px solid var(--gray-200);
            border-left: 5px solid;
            margin-bottom: 20px;
            transition: all 0.3s ease;
        }

        .network-card:hover {
            transform: translateX(5px);
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.08);
        }

        .network-card.critical { border-left-color: var(--critical); }
        .network-card.high { border-left-color: var(--warning); }
        .network-card.medium { border-left-color: #eab308; }
        .network-card.low { border-left-color: var(--info); }
        .network-card.minimal { border-left-color: var(--success); }

        .network-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 20px;
            flex-wrap: wrap;
            gap: 15px;
        }

        .network-ssid {
            font-size: 1.5em;
            font-weight: 700;
            color: var(--gray-900);
        }

        .risk-badge {
            padding: 8px 20px;
            border-radius: 20px;
            font-weight: 700;
            font-size: 0.85em;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .risk-badge.critical { background: #fee2e2; color: var(--critical); }
        .risk-badge.high { background: #fed7aa; color: #c2410c; }
        .risk-badge.medium { background: #fef08a; color: #a16207; }
        .risk-badge.low { background: #dbeafe; color: #1e40af; }
        .risk-badge.minimal { background: #d1fae5; color: #065f46; }

        .network-details {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 16px;
            margin: 20px 0;
        }

        .detail-item {
            padding: 14px;
            background: var(--gray-50);
            border-radius: 10px;
            border: 1px solid var(--gray-200);
        }

        .detail-label {
            color: var(--gray-600);
            font-size: 0.85em;
            font-weight: 600;
            margin-bottom: 6px;
            text-transform: uppercase;
        }

        .detail-value {
            font-weight: 700;
            font-size: 1.05em;
            color: var(--gray-900);
        }

        /* Signal Bar */
        .signal-bar {
            width: 100%;
            height: 8px;
            background: var(--gray-200);
            border-radius: 10px;
            overflow: hidden;
            margin-top: 8px;
        }

        .signal-fill {
            height: 100%;
            border-radius: 10px;
            transition: width 0.5s ease;
        }

        .signal-fill.excellent { background: var(--success); }
        .signal-fill.good { background: #84cc16; }
        .signal-fill.fair { background: var(--warning); }
        .signal-fill.poor { background: var(--danger); }

        /* Risks List */
        .risks-list, .recommendations-list {
            margin: 20px 0;
        }

        .risks-list h4, .recommendations-list h4 {
            color: var(--gray-900);
            font-weight: 700;
            margin-bottom: 12px;
            font-size: 1.1em;
        }

        .risks-list ul, .recommendations-list ul {
            list-style: none;
        }

        .risks-list li {
            padding: 12px 15px;
            background: #fef2f2;
            border-left: 4px solid var(--danger);
            margin-bottom: 10px;
            border-radius: 8px;
            font-weight: 500;
        }

        .recommendations-list li {
            padding: 12px 15px;
            background: #f0fdf4;
            border-left: 4px solid var(--success);
            margin-bottom: 10px;
            border-radius: 8px;
            font-weight: 500;
        }

        /* Status Bar */
        .status-bar {
            padding: 18px;
            background: var(--gray-100);
            border-radius: 10px;
            text-align: center;
            font-weight: 600;
            font-size: 1.05em;
            border: 1px solid var(--gray-200);
        }

        .status-bar.active {
            background: #d1fae5;
            border-color: var(--success);
            color: #065f46;
        }

        /* Settings */
        .setting-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 18px;
            background: var(--gray-50);
            border-radius: 10px;
            margin-bottom: 12px;
            border: 1px solid var(--gray-200);
        }

        .toggle-switch {
            position: relative;
            width: 54px;
            height: 28px;
        }

        .toggle-switch input {
            opacity: 0;
            width: 0;
            height: 0;
        }

        .slider {
            position: absolute;
            cursor: pointer;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background-color: var(--gray-300);
            transition: .3s;
            border-radius: 28px;
        }

        .slider:before {
            position: absolute;
            content: "";
            height: 20px;
            width: 20px;
            left: 4px;
            bottom: 4px;
            background-color: white;
            transition: .3s;
            border-radius: 50%;
        }

        input:checked + .slider {
            background-color: var(--success);
        }

        input:checked + .slider:before {
            transform: translateX(26px);
        }

        /* Empty State */
        .empty-state {
            text-align: center;
            padding: 60px 20px;
            color: var(--gray-600);
        }

        .empty-state i {
            font-size: 4em;
            color: var(--gray-300);
            margin-bottom: 20px;
        }

        .empty-state h3 {
            font-size: 1.5em;
            color: var(--gray-900);
            margin-bottom: 10px;
            font-weight: 700;
        }

        /* Responsive */
        @media (max-width: 768px) {
            header h1 { font-size: 1.8em; }
            .tabs { flex-direction: column; }
            .control-buttons { grid-template-columns: 1fr; }
            .stats-grid { grid-template-columns: repeat(2, 1fr); }
            .network-header { flex-direction: column; align-items: flex-start; }
        }

        /* Dark Mode */
        body.dark-mode {
            background: var(--gray-900);
            color: var(--gray-100);
        }

        body.dark-mode .card,
        body.dark-mode .stat-card,
        body.dark-mode .network-card,
        body.dark-mode .detail-item,
        body.dark-mode .setting-item,
        body.dark-mode .tabs {
            background: var(--gray-800);
            border-color: var(--gray-700);
        }

        body.dark-mode .search-bar {
            background: var(--gray-800);
            border-color: var(--gray-700);
            color: var(--gray-100);
        }
    </style>
</head>
<body>
    <!-- Theme Toggle -->
    <div class="theme-toggle" onclick="toggleDarkMode()">
        <i class="fas fa-moon" id="themeIcon"></i>
    </div>

    <div class="container">
        <header>
            <h1><i class="fas fa-shield-alt"></i> WiFi Security Suite</h1>
            <p>Professional Network Security Scanner & Protection Platform</p>
            <span class="header-badge">Enterprise Edition</span>
        </header>

        <!-- Tabs -->
        <div class="tabs">
            <div class="tab active" onclick="switchTab('dashboard')">
                <i class="fas fa-chart-line"></i> Dashboard
            </div>
            <div class="tab" onclick="switchTab('networks')">
                <i class="fas fa-wifi"></i> Networks (<span id="networkCount">0</span>)
            </div>
            <div class="tab" onclick="switchTab('alerts')">
                <i class="fas fa-bell"></i> Alerts (<span id="alertCount">0</span>)
            </div>
            <div class="tab" onclick="switchTab('tests')">
                <i class="fas fa-vial"></i> Security Tests
            </div>
            <div class="tab" onclick="switchTab('performance')">
                <i class="fas fa-tachometer-alt"></i> Performance
            </div>
            <div class="tab" onclick="switchTab('settings')">
                <i class="fas fa-cog"></i> Settings
            </div>
        </div>

        <!-- Dashboard Tab -->
        <div id="dashboard" class="tab-content active">
            <div class="card">
                <h2><i class="fas fa-gamepad"></i> Control Center</h2>
                <div class="control-buttons">
                    <button class="btn btn-primary" onclick="scanNetworks()">
                        <i class="fas fa-search"></i> Scan Networks
                    </button>
                    <button class="btn btn-success" id="monitorBtn" onclick="toggleMonitoring()">
                        <i class="fas fa-play"></i> Start Monitoring
                    </button>
                    <button class="btn btn-danger" onclick="detectEvilTwins()">
                        <i class="fas fa-user-ninja"></i> Detect Evil Twins
                    </button>
                    <button class="btn btn-warning" onclick="runAllTests()">
                        <i class="fas fa-flask"></i> Run All Tests
                    </button>
                    <button class="btn btn-info" onclick="checkPerformance()">
                        <i class="fas fa-bolt"></i> Performance Test
                    </button>
                    <button class="btn btn-primary" onclick="exportReport()">
                        <i class="fas fa-file-download"></i> Export Report
                    </button>
                </div>
                <div id="statusBar" class="status-bar">
                    <i class="fas fa-circle" style="color: #10b981;"></i>
                    <span id="statusText">Ready to scan networks</span>
                </div>
            </div>

            <!-- Statistics -->
            <div class="stats-grid">
                <div class="stat-card total">
                    <div class="stat-icon"><i class="fas fa-wifi"></i></div>
                    <div class="stat-label">Total Networks</div>
                    <div class="stat-value" id="totalNetworks">0</div>
                </div>
                <div class="stat-card critical">
                    <div class="stat-icon"><i class="fas fa-exclamation-triangle"></i></div>
                    <div class="stat-label">Critical Risk</div>
                    <div class="stat-value" id="criticalCount">0</div>
                </div>
                <div class="stat-card high">
                    <div class="stat-icon"><i class="fas fa-exclamation-circle"></i></div>
                    <div class="stat-label">High Risk</div>
                    <div class="stat-value" id="highCount">0</div>
                </div>
                <div class="stat-card medium">
                    <div class="stat-icon"><i class="fas fa-info-circle"></i></div>
                    <div class="stat-label">Medium Risk</div>
                    <div class="stat-value" id="mediumCount">0</div>
                </div>
                <div class="stat-card low">
                    <div class="stat-icon"><i class="fas fa-check-circle"></i></div>
                    <div class="stat-label">Low Risk</div>
                    <div class="stat-value" id="lowCount">0</div>
                </div>
                <div class="stat-card minimal">
                    <div class="stat-icon"><i class="fas fa-shield-alt"></i></div>
                    <div class="stat-label">Minimal Risk</div>
                    <div class="stat-value" id="minimalCount">0</div>
                </div>
            </div>
        </div>

        <!-- Networks Tab -->
        <div id="networks" class="tab-content">
            <div class="search-container">
                <input type="text" class="search-bar" id="networkSearch" 
                       placeholder="🔍 Search networks by SSID, vendor, or security type..." 
                       onkeyup="filterNetworks()">
            </div>

            <div class="card">
                <div class="control-buttons">
                    <button class="btn btn-danger" onclick="filterByRisk('Critical')">
                        <i class="fas fa-skull-crossbones"></i> Critical Only
                    </button>
                    <button class="btn btn-warning" onclick="filterByRisk('High')">
                        <i class="fas fa-exclamation-triangle"></i> High Risk
                    </button>
                    <button class="btn btn-success" onclick="filterByRisk('Minimal')">
                        <i class="fas fa-check"></i> Safe Networks
                    </button>
                    <button class="btn btn-info" onclick="filterByRisk('all')">
                        <i class="fas fa-list"></i> Show All
                    </button>
                </div>
            </div>

            <div id="networksContainer">
                <div class="empty-state">
                    <i class="fas fa-wifi"></i>
                    <h3>No networks scanned yet</h3>
                    <p>Click "Scan Networks" in the Dashboard to begin</p>
                </div>
            </div>
        </div>

        <!-- Alerts Tab -->
        <div id="alerts" class="tab-content">
            <div id="alertsContainer">
                <div class="empty-state">
                    <i class="fas fa-bell-slash"></i>
                    <h3>No alerts yet</h3>
                    <p>Security alerts will appear here when threats are detected</p>
                </div>
            </div>
        </div>

        <!-- Security Tests Tab -->
        <div id="tests" class="tab-content">
            <div class="card">
                <h2><i class="fas fa-flask"></i> Security Testing Suite</h2>
                <div class="control-buttons">
                    <button class="btn btn-warning" onclick="checkDNS()">
                        <i class="fas fa-server"></i> DNS Hijacking Test
                    </button>
                    <button class="btn btn-warning" onclick="checkSSL()">
                        <i class="fas fa-lock"></i> SSL Stripping Test
                    </button>
                    <button class="btn btn-warning" onclick="checkVPN()">
                        <i class="fas fa-shield-alt"></i> VPN Status Check
                    </button>
                    <button class="btn btn-danger" onclick="runAllTests()">
                        <i class="fas fa-flask"></i> Run All Tests
                    </button>
                </div>
            </div>
            <div id="testResults"></div>
        </div>

        <!-- Performance Tab -->
        <div id="performance" class="tab-content">
            <div class="card">
                <h2><i class="fas fa-tachometer-alt"></i> Network Performance</h2>
                <div class="control-buttons">
                    <button class="btn btn-info" onclick="checkPerformance()" style="width: 100%;">
                        <i class="fas fa-rocket"></i> Run Performance Test
                    </button>
                    <button class="btn btn-primary" onclick="checkBandwidth()" style="width: 100%;">
                        <i class="fas fa-chart-line"></i> Estimate Bandwidth
                    </button>
                </div>
            </div>
            <div id="performanceResults"></div>
        </div>

        <!-- Settings Tab -->
        <div id="settings" class="tab-content">
            <div class="card">
                <h2><i class="fas fa-cog"></i> Security Settings</h2>
                
                <div class="setting-item">
                    <div>
                        <h4>Auto-Disconnect</h4>
                        <p style="color: #64748b; font-size: 0.9em;">Automatically disconnect from dangerous networks</p>
                    </div>
                    <label class="toggle-switch">
                        <input type="checkbox" id="autoDisconnect">
                        <span class="slider"></span>
                    </label>
                </div>

                <div class="setting-item">
                    <div>
                        <h4>Auto-Firewall</h4>
                        <p style="color: #64748b; font-size: 0.9em;">Apply protective firewall rules automatically</p>
                    </div>
                    <label class="toggle-switch">
                        <input type="checkbox" id="autoFirewall">
                        <span class="slider"></span>
                    </label>
                </div>

                <div class="setting-item">
                    <div>
                        <h4>DNS Checking</h4>
                        <p style="color: #64748b; font-size: 0.9em;">Check for DNS hijacking during scans</p>
                    </div>
                    <label class="toggle-switch">
                        <input type="checkbox" id="dnsCheck" checked>
                        <span class="slider"></span>
                    </label>
                </div>

                <div class="setting-item">
                    <div>
                        <h4>Auto-Scan on Startup</h4>
                        <p style="color: #64748b; font-size: 0.9em;">Automatically scan networks when app starts</p>
                    </div>
                    <label class="toggle-switch">
                        <input type="checkbox" id="autoScan">
                        <span class="slider"></span>
                    </label>
                </div>

                <button class="btn btn-primary" onclick="saveSettings()" style="width: 100%; margin-top: 20px;">
                    <i class="fas fa-save"></i> Save All Settings
                </button>
            </div>
        </div>
    </div>

    <script>
        const API_URL = 'http://localhost:5000/api';
        let monitoringActive = false;
        let allNetworks = [];
        let currentFilter = 'all';

        function toggleDarkMode() {
            document.body.classList.toggle('dark-mode');
            const icon = document.getElementById('themeIcon');
            icon.className = document.body.classList.contains('dark-mode') ? 'fas fa-sun' : 'fas fa-moon';
        }

        function switchTab(tabName) {
            document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
            event.target.closest('.tab').classList.add('active');
            document.getElementById(tabName).classList.add('active');
            if (tabName === 'alerts') loadAlerts();
        }

        async function scanNetworks() {
            updateStatus('🔄 Scanning networks...', false);
            try {
                const response = await fetch(`${API_URL}/scan`, { method: 'POST' });
                const data = await response.json();
                if (data.success) {
                    allNetworks = data.networks;
                    displayNetworks(data.networks);
                    updateStatistics(data.networks);
                    updateStatus(`✅ Found ${data.networks.length} networks`, false);
                    document.getElementById('networkCount').textContent = data.networks.length;
                } else {
                    updateStatus('❌ Scan failed', false);
                }
            } catch (error) {
                updateStatus('❌ Error: ' + error.message, false);
            }
        }

        function displayNetworks(networks) {
            const container = document.getElementById('networksContainer');
            if (networks.length === 0) {
                container.innerHTML = '<div class="empty-state"><i class="fas fa-wifi-slash"></i><h3>No networks found</h3></div>';
                return;
            }
            networks.sort((a, b) => b.risk_score - a.risk_score);
            container.innerHTML = networks.map(n => {
                const signalQuality = getSignalQuality(n.signal);
                return `
                <div class="network-card ${n.risk_level.toLowerCase()}" data-risk="${n.risk_level}">
                    <div class="network-header">
                        <div class="network-ssid"><i class="fas fa-wifi"></i> ${escapeHtml(n.ssid)}</div>
                        <div class="risk-badge ${n.risk_level.toLowerCase()}">${n.risk_level} (${n.risk_score}/100)</div>
                    </div>
                    <div class="network-details">
                        <div class="detail-item">
                            <div class="detail-label"><i class="fas fa-fingerprint"></i> BSSID</div>
                            <div class="detail-value">${n.bssid || 'N/A'}</div>
                        </div>
                        <div class="detail-item">
                            <div class="detail-label"><i class="fas fa-lock"></i> Security</div>
                            <div class="detail-value">${n.security || 'Unknown'}</div>
                        </div>
                        <div class="detail-item">
                            <div class="detail-label"><i class="fas fa-signal"></i> Signal</div>
                            <div class="detail-value">${n.signal || 0}%</div>
                            <div class="signal-bar"><div class="signal-fill ${signalQuality}" style="width: ${n.signal || 0}%"></div></div>
                        </div>
                        <div class="detail-item">
                            <div class="detail-label"><i class="fas fa-broadcast-tower"></i> Channel</div>
                            <div class="detail-value">${n.channel || 'N/A'}</div>
                        </div>
                        <div class="detail-item">
                            <div class="detail-label"><i class="fas fa-industry"></i> Vendor</div>
                            <div class="detail-value">${n.vendor || 'Unknown'}</div>
                        </div>
                    </div>
                    ${n.risks && n.risks.length > 0 ? `
                        <div class="risks-list">
                            <h4><i class="fas fa-exclamation-triangle"></i> Security Risks:</h4>
                            <ul>${n.risks.map(r => `<li>${escapeHtml(r)}</li>`).join('')}</ul>
                        </div>
                    ` : ''}
                    ${n.recommendations && n.recommendations.length > 0 ? `
                        <div class="risks-list recommendations-list">
                            <h4><i class="fas fa-lightbulb"></i> Recommendations:</h4>
                            <ul>${n.recommendations.map(r => `<li>${escapeHtml(r)}</li>`).join('')}</ul>
                        </div>
                    ` : ''}
                </div>
            `}).join('');
        }

        function filterNetworks() {
            const searchTerm = document.getElementById('networkSearch').value.toLowerCase();
            const cards = document.querySelectorAll('.network-card');
            cards.forEach(card => {
                const text = card.textContent.toLowerCase();
                const matchesSearch = text.includes(searchTerm);
                const matchesFilter = currentFilter === 'all' || card.dataset.risk === currentFilter;
                card.style.display = (matchesSearch && matchesFilter) ? 'block' : 'none';
            });
        }

        function filterByRisk(riskLevel) {
            currentFilter = riskLevel;
            filterNetworks();
        }

        function updateStatistics(networks) {
            const stats = {total: networks.length, critical: 0, high: 0, medium: 0, low: 0, minimal: 0};
            networks.forEach(n => stats[n.risk_level.toLowerCase()]++);
            document.getElementById('totalNetworks').textContent = stats.total;
            document.getElementById('criticalCount').textContent = stats.critical;
            document.getElementById('highCount').textContent = stats.high;
            document.getElementById('mediumCount').textContent = stats.medium;
            document.getElementById('lowCount').textContent = stats.low;
            document.getElementById('minimalCount').textContent = stats.minimal;
        }

        async function toggleMonitoring() {
            const btn = document.getElementById('monitorBtn');
            if (!monitoringActive) {
                await fetch(`${API_URL}/monitor/start`, {method: 'POST'});
                monitoringActive = true;
                btn.innerHTML = '<i class="fas fa-pause"></i> Stop Monitoring';
                btn.classList.remove('btn-success');
                btn.classList.add('btn-danger');
                updateStatus('🟢 Monitoring active', true);
            } else {
                await fetch(`${API_URL}/monitor/stop`, {method: 'POST'});
                monitoringActive = false;
                btn.innerHTML = '<i class="fas fa-play"></i> Start Monitoring';
                btn.classList.remove('btn-danger');
                btn.classList.add('btn-success');
                updateStatus('🟡 Monitoring stopped', false);
            }
        }

        async function checkDNS() {
            updateStatus('🔒 Checking DNS...', false);
            const response = await fetch(`${API_URL}/dns/check`, {method: 'POST'});
            const data = await response.json();
            if (data.success) {
                updateStatus(data.safe ? '✅ DNS Safe' : '⚠️ DNS Issue', false);
                if (!data.safe) alert('DNS Issue:\\n' + data.suspicious.join('\\n'));
            }
        }

        async function checkSSL() {
            updateStatus('🔐 Checking SSL...', false);
            const response = await fetch(`${API_URL}/ssl/check`, {method: 'POST'});
            const data = await response.json();
            if (data.success) {
                updateStatus(data.detected ? '🚨 SSL Issue!' : '✅ SSL Safe', false);
                if (data.detected) alert('SSL Stripping Detected!');
            }
        }

        async function checkVPN() {
            const response = await fetch(`${API_URL}/vpn/check`, {method: 'POST'});
            const data = await response.json();
            if (data.success) {
                alert(data.message);
            }
        }

        async function detectEvilTwins() {
            updateStatus('👥 Detecting evil twins...', false);
            const response = await fetch(`${API_URL}/evil-twins`);
            const data = await response.json();
            if (data.success) {
                updateStatus(data.evil_twins.length > 0 ? 
                    `🚨 ${data.evil_twins.length} Evil Twin(s)` : '✅ No Evil Twins', false);
                if (data.evil_twins.length > 0) {
                    alert('Evil Twins Detected!\\n' + 
                        data.evil_twins.map(t => `${t.ssid}: ${t.reason}`).join('\\n'));
                }
            }
        }

        async function runAllTests() {
            updateStatus('🧪 Running all tests...', false);
            await checkDNS();
            await new Promise(r => setTimeout(r, 1000));
            await checkSSL();
            await new Promise(r => setTimeout(r, 1000));
            await checkVPN();
            updateStatus('✅ All tests complete', false);
        }

        async function checkPerformance() {
            updateStatus('⚡ Testing performance...', false);
            const response = await fetch(`${API_URL}/performance`);
            const data = await response.json();
            if (data.success) {
                const perf = data.performance;
                document.getElementById('performanceResults').innerHTML = `
                    <div class="card">
                        <h2><i class="fas fa-chart-bar"></i> Performance Results</h2>
                        <div class="network-details">
                            <div class="detail-item">
                                <div class="detail-label">Average Ping</div>
                                <div class="detail-value">${perf.avg_ping || 'N/A'} ms</div>
                            </div>
                            <div class="detail-item">
                                <div class="detail-label">Packet Loss</div>
                                <div class="detail-value">${perf.packet_loss || 0}%</div>
                            </div>
                            <div class="detail-item">
                                <div class="detail-label">Quality</div>
                                <div class="detail-value">${perf.quality || 'Unknown'}</div>
                            </div>
                        </div>
                    </div>
                `;
                updateStatus('✅ Performance test complete', false);
            }
        }

        async function checkBandwidth() {
            updateStatus('📊 Estimating bandwidth...', false);
            const response = await fetch(`${API_URL}/bandwidth`);
            const data = await response.json();
            if (data.success) {
                const bw = data.bandwidth;
                document.getElementById('performanceResults').innerHTML += `
                    <div class="card">
                        <h2><i class="fas fa-tachometer-alt"></i> Bandwidth Estimate</h2>
                        <div class="network-details">
                            <div class="detail-item">
                                <div class="detail-label">Estimated Speed</div>
                                <div class="detail-value">${bw.estimated_mbps || 'N/A'} Mbps</div>
                            </div>
                        </div>
                    </div>
                `;
                updateStatus('✅ Bandwidth test complete', false);
            }
        }

        async function loadAlerts() {
            const response = await fetch(`${API_URL}/alerts?limit=100`);
            const data = await response.json();
            const container = document.getElementById('alertsContainer');
            if (data.success && data.alerts.length > 0) {
                document.getElementById('alertCount').textContent = data.alerts.length;
                container.innerHTML = data.alerts.reverse().map(a => `
                    <div class="card" style="border-left: 5px solid ${getSeverityColor(a.severity)}">
                        <div style="display: flex; justify-content: space-between; margin-bottom: 15px;">
                            <span style="background: ${getSeverityColor(a.severity)}; color: white; padding: 6px 16px; border-radius: 20px; font-weight: 600;">${a.severity}</span>
                            <span style="color: #64748b;">${new Date(a.timestamp).toLocaleString()}</span>
                        </div>
                        <div style="font-weight: 700; font-size: 1.1em; margin-bottom: 8px;">${a.network}</div>
                        <div style="color: #64748b;">${a.details}</div>
                    </div>
                `).join('');
            } else {
                document.getElementById('alertCount').textContent = '0';
                container.innerHTML = '<div class="empty-state"><i class="fas fa-bell-slash"></i><h3>No alerts</h3></div>';
            }
        }

        async function exportReport() {
            const response = await fetch(`${API_URL}/report?format=json`);
            const data = await response.json();
            if (data.success) {
                const blob = new Blob([JSON.stringify(data.report, null, 2)], {type: 'application/json'});
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `wifi_report_${Date.now()}.json`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(url);
                alert('✅ Report exported!');
            }
        }

        async function saveSettings() {
            const settings = {
                auto_disconnect: document.getElementById('autoDisconnect').checked,
                auto_firewall: document.getElementById('autoFirewall').checked,
                dns_check: document.getElementById('dnsCheck').checked,
                auto_scan: document.getElementById('autoScan').checked
            };
            await fetch(`${API_URL}/settings`, {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify(settings)
            });
            alert('✅ Settings saved!');
        }

        function updateStatus(msg, active) {
            document.getElementById('statusText').textContent = msg;
            const bar = document.getElementById('statusBar');
            if (active) bar.classList.add('active');
            else bar.classList.remove('active');
        }

        function getSignalQuality(signal) {
            if (signal >= 70) return 'excellent';
            if (signal >= 50) return 'good';
            if (signal >= 30) return 'fair';
            return 'poor';
        }

        function getSeverityColor(severity) {
            const colors = {'Critical': '#dc2626', 'High': '#f59e0b', 'Medium': '#eab308', 'Warning': '#3b82f6', 'Info': '#10b981'};
            return colors[severity] || '#64748b';
        }

        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = text;
            return div.innerHTML;
        }

        window.onload = () => {
            updateStatus('🟢 Ready to scan', false);
            loadAlerts();
        };
    </script>
</body>
</html>
'''

# Flask App
app = Flask(__name__)
CORS(app)

suite = WiFiSecuritySuiteUltimate()
monitoring_thread = None

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/api/scan', methods=['POST'])
def api_scan():
    try:
        networks = suite.scan_networks()
        return jsonify({
            'success': True,
            'networks': [{'ssid': data['ssid'], **data} for key, data in networks.items()],
            'timestamp': datetime.now().isoformat()
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/monitor/start', methods=['POST'])
def api_start_monitor():
    global monitoring_thread
    if suite.monitoring_active:
        return jsonify({'success': False})
    monitoring_thread = threading.Thread(target=suite.continuous_monitoring)
    monitoring_thread.daemon = True
    monitoring_thread.start()
    return jsonify({'success': True})

@app.route('/api/monitor/stop', methods=['POST'])
def api_stop_monitor():
    suite.monitoring_active = False
    return jsonify({'success': True})

@app.route('/api/dns/check', methods=['POST'])
def api_check_dns():
    try:
        result = suite.check_dns_hijacking()
        return jsonify({'success': True, **result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/ssl/check', methods=['POST'])
def api_check_ssl():
    try:
        result = suite.check_ssl_stripping()
        return jsonify({'success': True, **result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/vpn/check', methods=['POST'])
def api_check_vpn():
    try:
        result = suite.check_vpn_status()
        return jsonify({'success': True, **result})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/evil-twins', methods=['GET'])
def api_evil_twins():
    try:
        twins = suite.detect_evil_twins()
        return jsonify({'success': True, 'evil_twins': twins})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/performance', methods=['GET'])
def api_performance():
    try:
        perf = suite.get_network_performance()
        return jsonify({'success': True, 'performance': perf})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/bandwidth', methods=['GET'])
def api_bandwidth():
    try:
        bw = suite.get_bandwidth_estimate()
        return jsonify({'success': True, 'bandwidth': bw})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/alerts', methods=['GET'])
def api_alerts():
    limit = request.args.get('limit', 100, type=int)
    return jsonify({'success': True, 'alerts': suite.alerts[-limit:]})

@app.route('/api/settings', methods=['GET', 'POST'])
def api_settings():
    if request.method == 'GET':
        return jsonify({'success': True, 'settings': suite.settings})
    else:
        try:
            suite.settings.update(request.json)
            return jsonify({'success': True, 'settings': suite.settings})
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/report', methods=['GET'])
def api_report():
    try:
        report = suite.generate_report()
        return jsonify({'success': True, 'report': report})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

if __name__ == '__main__':
    print("=" * 80)
    print("🛡️  WiFi Security Suite - Professional Edition")
    print("=" * 80)
    print("✨ Clean, Professional Design Loaded")
    print("🎨 Neutral Background | Corporate Styling | Dark Mode Ready")
    print("=" * 80)
    print("🚀 Server URL: http://localhost:5000")
    print("🌐 Open your browser to get started")
    print("⚠️  Run as Administrator for full functionality")
    print("=" * 80)
    app.run(host='127.0.0.1', port=5000, debug=False)
