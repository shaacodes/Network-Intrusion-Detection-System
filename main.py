#!/usr/bin/env python3
"""
FastAPI Backend for Intrusion Detection System
Kali Linux IDS Dashboard
"""

from fastapi import FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
from datetime import datetime
import json
import bcrypt
import uvicorn
from pathlib import Path
import pandas as pd
from contextlib import asynccontextmanager

# Try to import monitoring engine
try:
    from monitoring_engine import IDSEngine, get_ids_engine
    ENGINE_AVAILABLE = True
    print("[+] Monitoring engine imported successfully")
except ImportError as e:
    print(f"[!] Could not import monitoring_engine: {e}")
    ENGINE_AVAILABLE = False

# Initialize paths
BASE_DIR = Path(__file__).resolve().parent
CREDENTIAL_FILE = BASE_DIR / "credential" / "credential.json"
LOGS_DIR = BASE_DIR / "logs"
ALERTS_FILE = LOGS_DIR / "alerts.json"
TRAFFIC_FILE = LOGS_DIR / "traffic_logs.json"

# Create directories if they don't exist
LOGS_DIR.mkdir(exist_ok=True)
(BASE_DIR / "credential").mkdir(exist_ok=True)

# Global IDS Engine instance
ids_engine = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan context manager for startup/shutdown events"""
    global ids_engine
    print("[*] Initializing IDS Engine...")
    if ENGINE_AVAILABLE:
        ids_engine = get_ids_engine()
        print("[+] IDS Engine ready")
    else:
        print("[!] IDS Engine not available - running in demo mode")
        ids_engine = MockIDSEngine()
    yield
    print("[*] Shutting down IDS Engine...")
    if ids_engine and hasattr(ids_engine, 'running') and ids_engine.running:
        ids_engine.stop()
    print("[+] Shutdown complete")

# Initialize FastAPI
app = FastAPI(title="IDS Dashboard API", lifespan=lifespan)

# Mount static files
if (BASE_DIR / "css").exists():
    app.mount("/css", StaticFiles(directory=BASE_DIR / "css"), name="css")
if (BASE_DIR / "js").exists():
    app.mount("/js", StaticFiles(directory=BASE_DIR / "js"), name="js")

# Pydantic models
class LoginRequest(BaseModel):
    email: str
    password: str

class MonitoringConfig(BaseModel):
    start_ip: str
    end_ip: str
    ports: Optional[List[int]] = []
    monitor_all_ports: bool = True
    interface: str = "eth0"
    enable_blocking: bool = False

# Mock IDS Engine for when Scapy is not available
class MockIDSEngine:
    def __init__(self):
        self.running = False
        self.stats = {
            "alerts": 0,
            "port_scans": 0,
            "syn_scans": 0,
            "null_scans": 0,
            "fin_scans": 0,
            "xmas_scans": 0,
            "icmp_sweeps": 0,
            "start_time": None,
            "running": False,
            "blocked_ips": 0,
            "target_ip": None
        }
        self.blocked_ips = set()
        
    def configure(self, start_ip, end_ip=None, ports=None, monitor_all_ports=True, interface="eth0", enable_blocking=False):
        print(f"[Mock] Configuring target IP: {start_ip}")
        self.stats["target_ip"] = start_ip
        return True
        
    def start(self):
        self.running = True
        self.stats["running"] = True
        self.stats["start_time"] = datetime.now().isoformat()
        print("[Mock] IDS Engine started")
        
    def stop(self):
        self.running = False
        self.stats["running"] = False
        print("[Mock] IDS Engine stopped")
        
    def get_stats(self):
        return self.stats
        
    def get_config(self):
        return {
            "target_ip": self.stats.get("target_ip", "192.168.1.1"),
            "interface": "eth0",
            "monitor_all_ports": True,
            "enable_blocking": False
        }

# Helper functions
def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password against bcrypt hash"""
    try:
        return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))
    except:
        return False

def get_user_from_credential(email: str) -> Optional[Dict]:
    """Get user from credential.json"""
    try:
        with open(CREDENTIAL_FILE, 'r') as f:
            data = json.load(f)
            for user in data.get('users', []):
                if user['email'] == email:
                    return user
    except FileNotFoundError:
        # Create default credential file if not exists
        default_password = bcrypt.hashpw("admin123".encode('utf-8'), bcrypt.gensalt())
        default_users = {
            "users": [
                {"email": "admin@ids.com", "password": default_password.decode('utf-8')}
            ]
        }
        with open(CREDENTIAL_FILE, 'w') as f:
            json.dump(default_users, f, indent=2)
        return default_users['users'][0]
    except Exception as e:
        print(f"[!] Error reading credentials: {e}")
    return None

# Routes
@app.get("/", response_class=HTMLResponse)
async def root():
    """Redirect to login page"""
    return RedirectResponse(url="/login")

@app.get("/login", response_class=HTMLResponse)
async def login_page():
    """Serve login page"""
    login_html = BASE_DIR / "login.html"
    if login_html.exists():
        with open(login_html, 'r') as f:
            content = f.read()
            return HTMLResponse(content=content)
    return HTMLResponse(content="<h1>Login page not found</h1>")

@app.post("/api/login")
async def login(login_data: LoginRequest):
    """Authenticate user"""
    user = get_user_from_credential(login_data.email)
    
    if not user or not verify_password(login_data.password, user['password']):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )
    
    return {"message": "Login successful", "redirect": "/dashboard"}

@app.post("/api/signup")
async def signup(signup_data: LoginRequest):
    """Create a new user account"""
    try:
        with open(CREDENTIAL_FILE, 'r') as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        data = {"users": []}
    
    # Check for existing user
    for user in data.get('users', []):
        if user['email'] == signup_data.email:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Email already registered"
            )
    
    if len(signup_data.password) < 6:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 6 characters"
        )
    
    hashed_password = bcrypt.hashpw(signup_data.password.encode('utf-8'), bcrypt.gensalt())
    
    data['users'].append({
        "email": signup_data.email,
        "password": hashed_password.decode('utf-8')
    })
    
    with open(CREDENTIAL_FILE, 'w') as f:
        json.dump(data, f, indent=2)
    
    return {"message": "User created successfully"}

@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard():
    """Serve dashboard page"""
    index_html = BASE_DIR / "index.html"
    if index_html.exists():
        with open(index_html, 'r') as f:
            content = f.read()
            return HTMLResponse(content=content)
    return HTMLResponse(content="<h1>Dashboard</h1><p>index.html not found</p><a href='/monitoring'>Go to Monitoring</a>")

@app.get("/monitoring", response_class=HTMLResponse)
async def monitoring_page():
    """Serve monitoring page"""
    monitoring_html = BASE_DIR / "monitoring.html"
    if monitoring_html.exists():
        with open(monitoring_html, 'r') as f:
            content = f.read()
            return HTMLResponse(content=content)
    return HTMLResponse(content="<h1>Monitoring</h1><p>monitoring.html not found</p>")

@app.get("/alerts", response_class=HTMLResponse)
async def alerts_page():
    """Serve alerts page"""
    alerts_html = BASE_DIR / "alerts.html"
    if alerts_html.exists():
        with open(alerts_html, 'r') as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse(content="<h1>Alerts</h1><p>alerts.html not found</p>")

# API Endpoints for Monitoring
@app.post("/api/monitoring/start")
async def start_monitoring(config: MonitoringConfig):
    """Start the IDS monitoring engine"""
    global ids_engine
    
    if ids_engine is None:
        raise HTTPException(status_code=501, detail="IDS Engine not available")
    
    if ids_engine.running:
        return {"message": "Monitoring already running", "status": "running"}
    
    success = ids_engine.configure(
        start_ip=config.start_ip,
        end_ip=config.end_ip,
        ports=config.ports,
        monitor_all_ports=config.monitor_all_ports,
        interface=config.interface,
        enable_blocking=config.enable_blocking
    )
    
    if not success:
        raise HTTPException(status_code=400, detail="Invalid configuration")
    
    ids_engine.start()
    
    return {"message": "Monitoring started", "status": "running"}

@app.post("/api/monitoring/stop")
async def stop_monitoring():
    """Stop the IDS monitoring engine"""
    global ids_engine
    
    if ids_engine and ids_engine.running:
        ids_engine.stop()
        return {"message": "Monitoring stopped", "status": "stopped"}
    
    return {"message": "Monitoring not running", "status": "stopped"}

@app.get("/api/monitoring/status")
async def get_monitoring_status():
    """Get current monitoring status"""
    global ids_engine
    if ids_engine:
        return {
            "running": ids_engine.running if hasattr(ids_engine, 'running') else False,
            "stats": ids_engine.get_stats() if hasattr(ids_engine, 'get_stats') else {},
            "config": ids_engine.get_config() if hasattr(ids_engine, 'get_config') else {}
        }
    return {"running": False, "stats": {}, "config": {}}

@app.get("/api/traffic")
async def get_traffic_logs(limit: int = 50):
    """Get recent traffic logs (only alerts)"""
    try:
        if TRAFFIC_FILE.exists():
            with open(TRAFFIC_FILE, 'r') as f:
                logs = json.load(f)
                # Return only alerts or last N logs
                alerts_only = [log for log in logs if log.get('alert', False)]
                return alerts_only[-limit:] if alerts_only else logs[-limit:]
    except (json.JSONDecodeError, Exception) as e:
        print(f"[!] Error reading traffic logs: {e}")
    return []

@app.get("/api/alerts")
async def get_alerts(limit: int = 100):
    """Get recent alerts"""
    try:
        if ALERTS_FILE.exists():
            with open(ALERTS_FILE, 'r') as f:
                alerts = json.load(f)
                return alerts[-limit:] if limit > 0 else alerts
    except (json.JSONDecodeError, Exception) as e:
        print(f"[!] Error reading alerts: {e}")
    return []

@app.get("/api/stats")
async def get_stats():
    """Get statistics"""
    if ids_engine and hasattr(ids_engine, 'get_stats'):
        return ids_engine.get_stats()
    
    return {
        "alerts": 0,
        "port_scans": 0,
        "syn_scans": 0,
        "null_scans": 0,
        "fin_scans": 0,
        "xmas_scans": 0,
        "icmp_sweeps": 0,
        "running": False,
        "blocked_ips": 0,
        "target_ip": None,
        "start_time": None
    }

@app.get("/api/export/csv")  # Changed from POST to GET
async def export_csv():
    """Export alerts as CSV"""
    try:
        # Get only alerts from traffic logs
        if TRAFFIC_FILE.exists():
            with open(TRAFFIC_FILE, 'r') as f:
                logs = json.load(f)
                alerts = [log for log in logs if log.get('alert', False)]
        else:
            alerts = []
        
        if not alerts:
            alerts = [{
                "timestamp": datetime.now().isoformat(),
                "source_ip": "No alerts",
                "destination_ip": "N/A",
                "port": 0,
                "protocol": "N/A",
                "scan_type": "None",
                "alert": False,
                "attack_type": "None"
            }]
        
        df = pd.DataFrame(alerts)
        csv_file = LOGS_DIR / f"alerts_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        df.to_csv(csv_file, index=False)
        
        return FileResponse(
            path=csv_file,
            filename=csv_file.name,
            media_type='text/csv'
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/export/html")  # Changed from POST to GET
async def export_html():
    """Export alerts as HTML report"""
    try:
        if ALERTS_FILE.exists():
            with open(ALERTS_FILE, 'r') as f:
                alerts = json.load(f)
        else:
            alerts = []
        
        # Calculate statistics
        total_alerts = len(alerts)
        high_severity = len([a for a in alerts if a.get('severity') == 'HIGH'])
        medium_severity = len([a for a in alerts if a.get('severity') == 'MEDIUM'])
        
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>IDS Alert Report - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</title>
            <style>
                body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
                h1 {{ color: #333; border-bottom: 3px solid #667eea; padding-bottom: 10px; }}
                .container {{ max-width: 1200px; margin: 0 auto; background: white; border-radius: 10px; padding: 20px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
                .stats {{ display: flex; gap: 20px; margin: 20px 0; flex-wrap: wrap; }}
                .stat-card {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 10px; flex: 1; min-width: 150px; text-align: center; }}
                .stat-card h3 {{ margin: 0 0 10px 0; font-size: 14px; opacity: 0.9; }}
                .stat-card .number {{ font-size: 32px; font-weight: bold; }}
                table {{ border-collapse: collapse; width: 100%; margin-top: 20px; }}
                th, td {{ border: 1px solid #ddd; padding: 12px; text-align: left; }}
                th {{ background-color: #667eea; color: white; cursor: pointer; }}
                th:hover {{ background-color: #5a67d8; }}
                tr:nth-child(even) {{ background-color: #f2f2f2; }}
                .severity-high {{ background-color: #fee2e2; color: #c33; font-weight: bold; }}
                .severity-medium {{ background-color: #fff3e0; color: #f90; }}
                .severity-low {{ background-color: #e3f2fd; color: #2196f3; }}
                .badge {{ padding: 3px 8px; border-radius: 3px; font-size: 11px; font-weight: bold; }}
                .badge-high {{ background: #f44336; color: white; }}
                .badge-medium {{ background: #ff9800; color: white; }}
                .footer {{ margin-top: 20px; text-align: center; color: #666; font-size: 12px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>🛡️ IDS Alert Report</h1>
                <p><strong>Generated:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                
                <div class="stats">
                    <div class="stat-card">
                        <h3>Total Alerts</h3>
                        <div class="number">{total_alerts}</div>
                    </div>
                    <div class="stat-card">
                        <h3>High Severity</h3>
                        <div class="number">{high_severity}</div>
                    </div>
                    <div class="stat-card">
                        <h3>Medium Severity</h3>
                        <div class="number">{medium_severity}</div>
                    </div>
                </div>
                
                 <div class="table-wrapper" style="overflow-x: auto;">
                    <table id="alertsTable">
                        <thead>
                            <tr>
                                <th onclick="sortTable(0)">Timestamp ⬍</th>
                                <th onclick="sortTable(1)">Source IP ⬍</th>
                                <th onclick="sortTable(2)">Attack Type ⬍</th>
                                <th onclick="sortTable(3)">Scan Type ⬍</th>
                                <th onclick="sortTable(4)">Severity ⬍</th>
                                <th>Details</th>
                            </tr>
                        </thead>
                        <tbody>
        """
        
        for alert in alerts[-500:]:
            severity = alert.get('severity', 'MEDIUM')
            scan_type = alert.get('scan_type', alert.get('attack_type', 'N/A'))
            severity_class = f"severity-{severity.lower()}" if severity.lower() in ['high', 'medium', 'low'] else ''
            
            html_content += f"""
                            <tr class="{severity_class}">
                                <td>{alert.get('timestamp', 'N/A')[:19]}</td>
                                <td><code>{alert.get('source_ip', 'N/A')}</code></td>
                                <td><strong>{alert.get('attack_type', 'N/A')}</strong></td>
                                <td>{scan_type}</td>
                                <td><span class="badge badge-{severity.lower()}">{severity}</span></td>
                                <td>{alert.get('details', 'N/A')}</td>
                            </tr>
            """
        
        html_content += """
                        </tbody>
                    </table>
                </div>
                <div class="footer">
                    <p>IDS Security Report - Generated by Smart Detection System</p>
                </div>
            </div>
            
            <script>
                function sortTable(columnIndex) {
                    const table = document.getElementById('alertsTable');
                    const tbody = table.querySelector('tbody');
                    const rows = Array.from(tbody.querySelectorAll('tr'));
                    const isAscending = table.dataset.sortAsc === 'true';
                    
                    rows.sort((a, b) => {
                        let aVal = a.cells[columnIndex].innerText;
                        let bVal = b.cells[columnIndex].innerText;
                        
                        if (columnIndex === 0) {
                            aVal = new Date(aVal);
                            bVal = new Date(bVal);
                        }
                        
                        if (aVal < bVal) return isAscending ? -1 : 1;
                        if (aVal > bVal) return isAscending ? 1 : -1;
                        return 0;
                    });
                    
                    rows.forEach(row => tbody.appendChild(row));
                    table.dataset.sortAsc = !isAscending;
                }
            </script>
        </body>
        </html>
        """
        
        html_file = LOGS_DIR / f"alert_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        with open(html_file, 'w') as f:
            f.write(html_content)
        
        return FileResponse(
            path=html_file,
            filename=html_file.name,
            media_type='text/html'
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/block/ip/{ip_address}")
async def block_ip(ip_address: str):
    """Block an IP address using iptables"""
    import subprocess
    
    try:
        result = subprocess.run(
            ['sudo', 'iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP'],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode == 0:
            block_alert = {
                "timestamp": datetime.now().isoformat(),
                "source_ip": ip_address,
                "attack_type": "IP Blocked",
                "scan_type": "Admin Action",
                "severity": "INFO",
                "details": f"IP {ip_address} blocked by administrator"
            }
            
            try:
                with open(ALERTS_FILE, 'r') as f:
                    alerts = json.load(f)
            except:
                alerts = []
            
            alerts.append(block_alert)
            with open(ALERTS_FILE, 'w') as f:
                json.dump(alerts, f, indent=2)
            
            return {"message": f"IP {ip_address} blocked successfully", "status": "success"}
        else:
            return {"message": f"Failed to block IP: {result.stderr}", "status": "error"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/blocked-ips")
async def get_blocked_ips():
    """Get list of blocked IPs from iptables"""
    import subprocess
    
    try:
        result = subprocess.run(
            ['sudo', 'iptables', '-L', 'INPUT', '-n'],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        blocked_ips = []
        for line in result.stdout.split('\n'):
            if 'DROP' in line:
                parts = line.split()
                for i, part in enumerate(parts):
                    if part == 'source' and i+1 < len(parts):
                        blocked_ips.append(parts[i+1])
        
        return {"blocked_ips": blocked_ips}
    except Exception as e:
        return {"blocked_ips": [], "error": str(e)}

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="warning"  # Changed to warning to reduce spam
    )
