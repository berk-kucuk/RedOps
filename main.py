#!/usr/bin/env python3
"""
RedOps - Web-based Red Team Penetration Testing Platform
"""

import asyncio
import json
import uuid
from datetime import datetime
from typing import Dict, List, Optional
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
import uvicorn

from tools.executor import executor

# Create app instance
app = FastAPI(title="RedOps", description="Red Team Penetration Testing Platform")

# Setup templates and static files
templates = Jinja2Templates(directory="templates")

# Create directories if they don't exist
Path("templates").mkdir(exist_ok=True)
Path("static").mkdir(exist_ok=True)
Path("static/css").mkdir(exist_ok=True)
Path("static/js").mkdir(exist_ok=True)
Path("results").mkdir(exist_ok=True)
Path("tools").mkdir(exist_ok=True)

# WebSocket connections
websocket_connections: Dict[str, WebSocket] = {}

# Pydantic models
class ScanRequest(BaseModel):
    tool: str  # nmap, nikto, nuclei
    target: str
    options: Optional[Dict] = {}

class ScanStatus(BaseModel):
    scan_id: str
    status: str  # pending, running, completed, failed
    tool: str
    target: str
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    progress: int = 0

# Routes
@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    """Main dashboard page"""
    return templates.TemplateResponse("dashboard.html", {"request": request})

@app.get("/api/scans")
async def get_scans():
    """Get all scan statuses"""
    scans = executor.get_all_scans()
    # Limit output size for API response
    limited_scans = []
    for scan in scans:
        scan_dict = scan.to_dict()
        # Truncate large outputs for API response
        if scan_dict.get('output') and len(scan_dict['output']) > 5000:
            scan_dict['output'] = scan_dict['output'][:5000] + "\n... [Output truncated - too large for API response]"
        if scan_dict.get('error') and len(scan_dict['error']) > 2000:
            scan_dict['error'] = scan_dict['error'][:2000] + "\n... [Error truncated - too large for API response]"
        limited_scans.append(scan_dict)
    return {"scans": limited_scans}

@app.post("/api/scans")
async def start_scan(scan_request: ScanRequest):
    """Start a new scan"""
    try:
        scan_id = await executor.start_scan(
            tool=scan_request.tool,
            target=scan_request.target,
            options=scan_request.options
        )
        
        # Notify via WebSocket
        await broadcast_scan_update(scan_id, {
            "type": "scan_started",
            "scan_id": scan_id,
            "tool": scan_request.tool,
            "target": scan_request.target
        })
        
        return {"scan_id": scan_id, "status": "started"}
    
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/scans/{scan_id}")
async def get_scan_status(scan_id: str):
    """Get specific scan status"""
    scan_result = executor.get_scan_result(scan_id)
    if not scan_result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan_result.to_dict()

@app.get("/api/scans/{scan_id}/results")
async def get_scan_results(scan_id: str):
    """Get scan results"""
    scan_result = executor.get_scan_result(scan_id)
    if not scan_result:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return {
        "scan_id": scan_id,
        "tool": scan_result.tool,
        "target": scan_result.target,
        "command": scan_result.command,
        "status": scan_result.status.value,
        "output": scan_result.output,
        "error": scan_result.error,
        "duration": scan_result.end_time - scan_result.start_time if scan_result.end_time else None
    }

@app.delete("/api/scans/{scan_id}")
async def cancel_scan(scan_id: str):
    """Cancel a running scan"""
    success = await executor.cancel_scan(scan_id)
    if not success:
        raise HTTPException(status_code=404, detail="Scan not found or already completed")
    
    await broadcast_scan_update(scan_id, {
        "type": "scan_cancelled",
        "scan_id": scan_id
    })
    
    return {"message": "Scan cancelled successfully"}

@app.delete("/api/scans")
async def clear_scans():
    """Clear all completed scans"""
    try:
        executor.clear_completed_scans()
        return {"message": "Completed scans cleared successfully"}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/tools")
async def get_available_tools():
    """Get list of available tools"""
    return {
        "tools": list(executor.tool_configs.keys()),
        "tool_info": {
            tool: {"binary": config["binary"], "timeout": config["timeout"]}
            for tool, config in executor.tool_configs.items()
        }
    }

@app.websocket("/ws/{scan_id}")
async def websocket_endpoint(websocket: WebSocket, scan_id: str):
    """WebSocket for real-time scan logs"""
    await websocket.accept()
    websocket_connections[scan_id] = websocket
    
    try:
        # Send current scan status
        scan_result = executor.get_scan_result(scan_id)
        if scan_result:
            await websocket.send_text(json.dumps({
                "type": "status",
                "scan_id": scan_id,
                "status": scan_result.status.value,
                "tool": scan_result.tool,
                "target": scan_result.target
            }))
        
        # Stream real-time output if scan exists (running or completed)
        scan_result = executor.get_scan_result(scan_id)
        if scan_result:
            # If scan is completed, send all output at once
            if scan_result.status.value in ['completed', 'failed']:
                if scan_result.output:
                    for line in scan_result.output.split('\n'):
                        # Send every line exactly as produced, including blank lines
                        await websocket.send_text(json.dumps({
                            "type": "output",
                            "timestamp": datetime.now().isoformat(),
                            "data": line
                        }))
                await websocket.send_text(json.dumps({
                    "type": "completed" if scan_result.status.value == 'completed' else "failed",
                    "timestamp": datetime.now().isoformat(),
                    "message": f"Scan {scan_result.status.value}"
                }))
            else:
                # Stream real-time for running scans
                try:
                    print(f"Starting WebSocket stream for scan {scan_id}")
                    async for line in executor.get_scan_output_stream(scan_id):
                        print(f"WebSocket received line: {line[:50]}...")
                        await websocket.send_text(json.dumps({
                            "type": "output",
                            "timestamp": datetime.now().isoformat(),
                            "data": line
                        }))
                    print(f"WebSocket stream ended for scan {scan_id}")
                except Exception as e:
                    print(f"WebSocket streaming error: {e}")
                    # Send error message
                    await websocket.send_text(json.dumps({
                        "type": "error",
                        "timestamp": datetime.now().isoformat(),
                        "message": f"Streaming error: {str(e)}"
                    }))
        
        # Keep connection alive
        while True:
            await websocket.receive_text()
            
    except WebSocketDisconnect:
        if scan_id in websocket_connections:
            del websocket_connections[scan_id]

@app.websocket("/ws/global")
async def global_websocket_endpoint(websocket: WebSocket):
    """Global WebSocket for system-wide updates"""
    await websocket.accept()
    connection_id = str(uuid.uuid4())
    websocket_connections[f"global_{connection_id}"] = websocket
    
    try:
        # Send current system status
        active_scans = executor.get_active_scans()
        await websocket.send_text(json.dumps({
            "type": "system_status",
            "active_scans": len(active_scans),
            "total_scans": len(executor.get_all_scans())
        }))
        
        # Keep connection alive
        while True:
            await websocket.receive_text()
            
    except WebSocketDisconnect:
        if f"global_{connection_id}" in websocket_connections:
            del websocket_connections[f"global_{connection_id}"]

async def broadcast_scan_update(scan_id: str, update_data: dict):
    """Broadcast scan updates to all connected clients"""
    message = {
        "timestamp": datetime.now().isoformat(),
        **update_data
    }
    
    # Send to scan-specific connections
    if scan_id in websocket_connections:
        try:
            await websocket_connections[scan_id].send_text(json.dumps(message))
        except:
            if scan_id in websocket_connections:
                del websocket_connections[scan_id]
    
    # Send to global connections
    global_connections = [k for k in websocket_connections.keys() if k.startswith("global_")]
    for conn_id in global_connections:
        try:
            await websocket_connections[conn_id].send_text(json.dumps(message))
        except:
            if conn_id in websocket_connections:
                del websocket_connections[conn_id]

# Background task to monitor scan status changes
async def scan_monitor():
    """Monitor scan status changes and broadcast updates"""
    previous_scans = {}
    
    while True:
        try:
            current_scans = {scan.scan_id: scan for scan in executor.get_all_scans()}
            
            # Check for status changes
            for scan_id, scan in current_scans.items():
                if scan_id not in previous_scans:
                    continue
                
                prev_scan = previous_scans[scan_id]
                if prev_scan.status != scan.status:
                    await broadcast_scan_update(scan_id, {
                        "type": "status_change",
                        "scan_id": scan_id,
                        "old_status": prev_scan.status.value,
                        "new_status": scan.status.value,
                        "tool": scan.tool,
                        "target": scan.target
                    })
            
            previous_scans = current_scans
            await asyncio.sleep(2)  # Check every 2 seconds
            
        except Exception as e:
            print(f"Error in scan monitor: {e}")
            await asyncio.sleep(5)

# Start background tasks
@app.on_event("startup")
async def startup_event():
    """Start background tasks"""
    asyncio.create_task(scan_monitor())

# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)
