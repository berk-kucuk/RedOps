import asyncio
import json
import uuid
import time
import re
import os
import signal
from typing import Dict, List, Optional, AsyncGenerator
from dataclasses import dataclass, asdict
from enum import Enum
import subprocess
import shlex
import os
import signal

class ScanStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

@dataclass
class ScanResult:
    scan_id: str
    tool: str
    target: str
    command: str
    status: ScanStatus
    start_time: float
    end_time: Optional[float] = None
    output: str = ""
    error: str = ""
    exit_code: Optional[int] = None
    
    def to_dict(self):
        # Derive a coarse progress value when not tracked explicitly
        is_terminal = self.status in {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}
        progress = 100 if is_terminal else 0
        return {
            **asdict(self),
            'status': self.status.value,
            'duration': self.end_time - self.start_time if self.end_time else None,
            'progress': progress
        }

def clean_ansi_codes(text: str) -> str:
    """Remove ANSI color codes from text"""
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    return ansi_escape.sub('', text)

class ToolExecutor:
    def __init__(self):
        self.active_scans: Dict[str, asyncio.subprocess.Process] = {}
        self.scan_results: Dict[str, ScanResult] = {}
        self.scan_queues: Dict[str, asyncio.Queue] = {}
        self.max_stored_scans = 20  # Limit stored scans to prevent memory issues
        
        # Tool configurations
        self.tool_configs = {
            'nmap': {
                'binary': '/usr/bin/nmap',
                'base_args': [],
                'timeout': 300
            },
            'nikto': {
                'binary': '/usr/bin/nikto',
                'base_args': [],
                'timeout': 600  # Reduce timeout
            },
            'nuclei': {
                'binary': '/usr/bin/nuclei',
                'base_args': [],
                'timeout': 600
            },
            'dnsrecon': {
                'binary': '/usr/bin/dnsrecon',
                'base_args': [],  # -j requires a file path; avoid to prevent instant exit
                'timeout': 180
            },
            'dnsenum': {
                'binary': '/usr/bin/dnsenum',
                'base_args': [],
                'timeout': 300
            },
            'subfinder': {
                'binary': '/usr/bin/subfinder',
                'base_args': [],
                'timeout': 120
            },
            'whatweb': {
                'binary': '/usr/bin/whatweb',
                'base_args': [],
                'timeout': 60
            },
            'httpx': {
                'binary': '/usr/bin/httpx',
                'base_args': [],
                'timeout': 120
            },
            'ffuf': {
                'binary': '/usr/bin/ffuf',
                'base_args': [],
                'timeout': 300
            },
            'dig': {
                'binary': '/usr/bin/dig',
                'base_args': [],  # +json not universally available
                'timeout': 40
            }
        }
    
    def build_command(self, tool: str, target: str, options: Dict[str, any] = None) -> List[str]:
        """Build command based on tool and options"""
        if tool not in self.tool_configs:
            raise ValueError(f"Unsupported tool: {tool}")
        
        config = self.tool_configs[tool]
        cmd = [config['binary']] + config['base_args']
        
        # Tool-specific command building
        if tool == 'nmap':
            cmd = self._build_nmap_command(cmd, target, options)
        elif tool == 'nikto':
            cmd = self._build_nikto_command(cmd, target, options)
        elif tool == 'nuclei':
            cmd = self._build_nuclei_command(cmd, target, options)
        elif tool == 'dnsrecon':
            cmd = self._build_dnsrecon_command(cmd, target, options)
        elif tool == 'dnsenum':
            cmd = self._build_dnsenum_command(cmd, target, options)
        elif tool == 'subfinder':
            cmd = self._build_subfinder_command(cmd, target, options)
        elif tool == 'whatweb':
            cmd = self._build_whatweb_command(cmd, target, options)
        elif tool == 'httpx':
            cmd = self._build_httpx_command(cmd, target, options)
        elif tool == 'ffuf':
            cmd = self._build_ffuf_command(cmd, target, options)
        elif tool == 'dig':
            cmd = self._build_dig_command(cmd, target, options)
        
        # Append raw flags passed from UI without imposing defaults
        if options and isinstance(options.get('flags'), list):
            for raw_flag in options['flags']:
                if not raw_flag:
                    continue
                # split preserving quoted values
                for part in shlex.split(raw_flag):
                    cmd.append(part)
        
        return cmd
    
    def _build_nmap_command(self, cmd: List[str], target: str, options: Dict) -> List[str]:
        if options:
            ports = options.get('nmap-ports') or options.get('ports')
            timing = options.get('nmap-timing') or options.get('timing')
            if ports:
                cmd.extend(['-p', ports])
            if timing:
                cmd.append(timing)
        cmd.append(target)
        return cmd
    
    def _build_nikto_command(self, cmd: List[str], target: str, options: Dict) -> List[str]:
        cmd.extend(['-h', target])
        if options:
            port = options.get('nikto-port') or options.get('port')
            timeout = options.get('nikto-timeout') or options.get('timeout')
            if port:
                cmd.extend(['-port', port])
            if timeout:
                cmd.extend(['-timeout', str(timeout)])
        return cmd
    
    def _build_nuclei_command(self, cmd: List[str], target: str, options: Dict) -> List[str]:
        # Nuclei v3+ uses -u for target URL; do not add flags unless provided
        if not target.startswith(('http://', 'https://')):
            target = f'http://{target}'
        cmd.extend(['-u', target])
        if options:
            severity = options.get('nuclei-severity') or options.get('severity')
            tags = options.get('nuclei-tags') or options.get('tags')
            if severity:
                cmd.extend(['-severity', severity])
            if tags:
                cmd.extend(['-tags', tags])
        return cmd
    
    def _build_dnsrecon_command(self, cmd: List[str], target: str, options: Dict) -> List[str]:
        cmd.extend(['-d', target])
        return cmd
    
    def _build_dnsenum_command(self, cmd: List[str], target: str, options: Dict) -> List[str]:
        cmd.append(target)
        # Do not force a wordlist path; rely on defaults if available
        return cmd
    
    def _build_subfinder_command(self, cmd: List[str], target: str, options: Dict) -> List[str]:
        cmd.extend(['-d', target])
        return cmd
    
    def _build_whatweb_command(self, cmd: List[str], target: str, options: Dict) -> List[str]:
        cmd.append(target)
        return cmd
    
    def _build_httpx_command(self, cmd: List[str], target: str, options: Dict) -> List[str]:
        # httpx takes URL directly, not with -u flag
        if not target.startswith(('http://', 'https://')):
            target = f'http://{target}'
        cmd.append(target)
        return cmd
    
    def _build_ffuf_command(self, cmd: List[str], target: str, options: Dict) -> List[str]:
        wordlist = None
        if options and (options.get('ffuf-wordlist') or options.get('wordlist')):
            wordlist = options.get('ffuf-wordlist') or options.get('wordlist')
        else:
            # Try common locations
            candidates = [
                '/usr/share/dirb/wordlists/common.txt',
                '/usr/share/wordlists/dirb/common.txt',
                '/usr/share/seclists/Discovery/Web-Content/common.txt',
                '/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt'
            ]
            for path in candidates:
                if os.path.exists(path):
                    wordlist = path
                    break
        if not wordlist:
            # Fallback to a minimal in-memory list via -w - and provide via stdin is complex; use tiny packaged list
            # As a safe default, point to /etc/hosts if nothing else available to avoid failure
            wordlist = '/etc/hosts'
        cmd.extend(['-w', wordlist])
        cmd.extend(['-u', f"{target}/FUZZ"])
        return cmd
    
    def _build_dig_command(self, cmd: List[str], target: str, options: Dict) -> List[str]:
        cmd.append(target)
        if options:
            if options.get('dig-type'):
                cmd.append(options['dig-type'])
        return cmd
    
    async def start_scan(self, tool: str, target: str, options: Dict = None) -> str:
        """Start a new scan and return scan ID"""
        scan_id = str(uuid.uuid4())
        
        try:
            command = self.build_command(tool, target, options)
            command_str = ' '.join(shlex.quote(arg) for arg in command)
            
            # Create scan result
            scan_result = ScanResult(
                scan_id=scan_id,
                tool=tool,
                target=target,
                command=command_str,
                status=ScanStatus.PENDING,
                start_time=time.time()
            )
            
            self.scan_results[scan_id] = scan_result
            
            # Start the process
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                preexec_fn=os.setsid  # Create new process group
            )
            
            self.active_scans[scan_id] = process
            scan_result.status = ScanStatus.RUNNING
            # Create output queue per scan
            self.scan_queues[scan_id] = asyncio.Queue()
            # Start output streaming task
            asyncio.create_task(self._stream_output(scan_id, process))
            
            # Start monitoring task
            asyncio.create_task(self._monitor_scan(scan_id, process))
            
            return scan_id
            
        except Exception as e:
            if scan_id in self.scan_results:
                self.scan_results[scan_id].status = ScanStatus.FAILED
                self.scan_results[scan_id].error = str(e)
                self.scan_results[scan_id].end_time = time.time()
            raise
    
    async def _monitor_scan(self, scan_id: str, process: asyncio.subprocess.Process):
        """Monitor scan execution"""
        scan_result = self.scan_results[scan_id]
        
        try:
            # Wait for process completion with timeout
            timeout = self.tool_configs[scan_result.tool]['timeout']
            await asyncio.wait_for(process.wait(), timeout=timeout)
            scan_result.exit_code = process.returncode
            if process.returncode == 0:
                scan_result.status = ScanStatus.COMPLETED
            else:
                # If tool produced output or error, consider it completed with warnings
                has_any_output = (scan_result.output and scan_result.output.strip()) or (scan_result.error and scan_result.error.strip())
                scan_result.status = ScanStatus.COMPLETED if has_any_output else ScanStatus.FAILED
            
        except asyncio.TimeoutError:
            # Kill the process group
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGTERM)
                await asyncio.sleep(5)  # Give it time to terminate gracefully
                if process.returncode is None:
                    os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass  # Process already terminated
            
            scan_result.status = ScanStatus.FAILED
            scan_result.error = "Scan timed out"
            scan_result.exit_code = -1
            
        except Exception as e:
            scan_result.status = ScanStatus.FAILED
            scan_result.error = f"Execution error: {str(e)}"
            scan_result.exit_code = -1
        
        finally:
            scan_result.end_time = time.time()
            if scan_id in self.active_scans:
                del self.active_scans[scan_id]
            # Drain remaining queue items without blocking
            q = self.scan_queues.get(scan_id)
            if q is not None:
                try:
                    while True:
                        line = q.get_nowait()
                        if line:
                            scan_result.output += line
                except asyncio.QueueEmpty:
                    pass
    
    async def cancel_scan(self, scan_id: str) -> bool:
        """Cancel a running scan"""
        if scan_id not in self.active_scans:
            return False
        
        process = self.active_scans[scan_id]
        try:
            # Kill the process group
            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
            await asyncio.sleep(2)
            if process.returncode is None:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            
            self.scan_results[scan_id].status = ScanStatus.CANCELLED
            self.scan_results[scan_id].end_time = time.time()
            
            return True
            
        except ProcessLookupError:
            return True  # Process already terminated
        except Exception:
            return False
    
    def get_scan_result(self, scan_id: str) -> Optional[ScanResult]:
        """Get scan result by ID"""
        return self.scan_results.get(scan_id)
    
    def get_all_scans(self) -> List[ScanResult]:
        """Get all scan results"""
        self._cleanup_old_scans()
        return list(self.scan_results.values())
    
    def _cleanup_old_scans(self):
        """Remove old scans to prevent memory issues"""
        if len(self.scan_results) > self.max_stored_scans:
            # Sort by start time and keep only the most recent scans
            sorted_scans = sorted(
                self.scan_results.items(),
                key=lambda x: x[1].start_time,
                reverse=True
            )
            # Keep only the most recent scans
            scans_to_keep = dict(sorted_scans[:self.max_stored_scans])
            self.scan_results = scans_to_keep
    
    def clear_completed_scans(self):
        """Clear all completed/failed scans"""
        active_scan_ids = set(self.active_scans.keys())
        self.scan_results = {
            scan_id: result for scan_id, result in self.scan_results.items()
            if scan_id in active_scan_ids or result.status == ScanStatus.RUNNING
        }
    
    def get_active_scans(self) -> List[str]:
        """Get list of active scan IDs"""
        return list(self.active_scans.keys())
    
    async def get_scan_output_stream(self, scan_id: str) -> AsyncGenerator[str, None]:
        """Get real-time output stream for a scan"""
        q = self.scan_queues.get(scan_id)
        if q is None:
            return
        
        # Stream from internal queue while process is running or queue has items
        while True:
            try:
                line = await asyncio.wait_for(q.get(), timeout=2.0)
                if line:
                    yield line
                else:
                    break
            except asyncio.TimeoutError:
                # Check if scan is still running
                result = self.get_scan_result(scan_id)
                if result and result.status.value in ['completed', 'failed', 'cancelled']:
                    break
                continue

    async def _stream_output(self, scan_id: str, process: asyncio.subprocess.Process) -> None:
        """Read stdout/stderr incrementally, append to results and enqueue for streaming."""
        q = self.scan_queues.get(scan_id)
        scan_result = self.scan_results.get(scan_id)
        if q is None or scan_result is None:
            return
        
        async def _read_stream(stream, is_stderr: bool = False):
            try:
                while True:
                    line = await stream.readline()
                    if not line:
                        break
                    text = line.decode('utf-8', errors='ignore')
                    # Clean ANSI color codes
                    text = clean_ansi_codes(text)
                    
                    # Prefix stderr lines for clarity
                    if is_stderr:
                        prefixed = f"[stderr] {text}"
                        scan_result.error += text
                        await q.put(prefixed)
                        scan_result.output += prefixed
                    else:
                        scan_result.output += text
                        await q.put(text)
            except Exception:
                pass
        
        await asyncio.gather(
            _read_stream(process.stdout, is_stderr=False),
            _read_stream(process.stderr, is_stderr=True)
        )

# Global executor instance
executor = ToolExecutor()
