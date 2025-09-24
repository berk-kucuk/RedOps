/**
 * RedOps Frontend JavaScript
 * Handles WebSocket connections, form submissions, and real-time updates
 */

class RedOpsApp {
    constructor() {
        this.activeScans = new Map();
        this.websockets = new Map();
        this.currentScanId = null;
        
        this.initializeElements();
        this.bindEvents();
        this.loadActiveScans();
        this.startPeriodicUpdates();
    }

    initializeElements() {
        // Form elements
        this.scanForm = document.getElementById('scan-form');
        this.toolSelect = document.getElementById('tool-select');
        this.targetInput = document.getElementById('target-input');
        this.startScanBtn = document.getElementById('start-scan-btn');
        
        // Tool option containers
        this.nmapOptions = document.getElementById('nmap-options');
        this.niktoOptions = document.getElementById('nikto-options');
        this.nucleiOptions = document.getElementById('nuclei-options');
        this.dnsreconOptions = document.getElementById('dnsrecon-options');
        this.dnsenumOptions = document.getElementById('dnsenum-options');
        this.subfinderOptions = document.getElementById('subfinder-options');
        this.whatwebOptions = document.getElementById('whatweb-options');
        this.httpxOptions = document.getElementById('httpx-options');
        this.ffufOptions = document.getElementById('ffuf-options');
        this.digOptions = document.getElementById('dig-options');
        
        // Lists
        this.activeScansContainer = document.getElementById('active-scans-list');
        this.resultsContainer = document.getElementById('results-list');
        this.kpiTotal = document.getElementById('kpi-total');
        this.kpiRunning = document.getElementById('kpi-running');
        this.kpiCompleted = document.getElementById('kpi-completed');
        this.kpiFailed = document.getElementById('kpi-failed');
        this.historyTbody = document.getElementById('history-tbody');
        this.templateToolSelect = document.getElementById('template-tool-select');
        this.templateList = document.getElementById('template-list');
        this.previewCommand = document.getElementById('preview-command');
        
        // Modal elements
        this.modal = document.getElementById('scan-modal');
        this.modalTitle = document.getElementById('modal-title');
        this.modalTool = document.getElementById('modal-tool');
        this.modalTarget = document.getElementById('modal-target');
        this.modalStatus = document.getElementById('modal-status');
        this.modalProgress = document.getElementById('modal-progress');
        this.modalProgressText = document.getElementById('modal-progress-text');
        this.logsContainer = document.getElementById('logs-container');
        this.resultsSection = document.getElementById('results-section');
        this.resultsContent = document.getElementById('results-content');
        
        // Status indicator
        this.connectionStatus = document.getElementById('connection-badge');
    }

    bindEvents() {
        // Form submission
        this.scanForm.addEventListener('submit', (e) => this.handleScanSubmit(e));
        
        // Tool selection change
        this.toolSelect.addEventListener('change', (e) => this.handleToolChange(e));
        
        // Input validation
        this.targetInput.addEventListener('input', () => this.validateTarget());
        this.targetInput.addEventListener('blur', () => this.validateTarget());
        
        // Navigation
        document.querySelectorAll('.nav-item').forEach(item => {
            item.addEventListener('click', (e) => this.handleNavigation(e));
        });
        
        // Preset button handlers
        document.addEventListener('click', (e) => {
            if (e.target.classList.contains('btn-preset')) {
                this.handlePresetClick(e.target.getAttribute('data-preset'));
            }
        });
        
        // Modal events
        document.querySelector('.close').addEventListener('click', () => this.closeModal());
        this.modal.addEventListener('click', (e) => {
            if (e.target === this.modal) this.closeModal();
        });
        
        // Download results
        document.getElementById('download-results').addEventListener('click', () => this.downloadResults());
        
        // Clear scans
        document.getElementById('clear-scans-btn').addEventListener('click', () => this.clearScans());
        
        // Keyboard shortcuts
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') this.closeModal();
            if (e.ctrlKey && e.key === 'Enter') {
                e.preventDefault();
                this.handleScanSubmit(new Event('submit'));
            }
        });

        // Tabs in modal
        document.addEventListener('click', (e) => {
            if (e.target.classList.contains('tab-button')) {
                document.querySelectorAll('.tab-button').forEach(b => b.classList.remove('active'));
                e.target.classList.add('active');
                const tab = e.target.getAttribute('data-tab');
                if (tab === 'logs') {
                    document.querySelector('.logs-section').style.display = 'block';
                    document.querySelector('.results-section').style.display = 'none';
                } else {
                    document.querySelector('.logs-section').style.display = 'none';
                    document.querySelector('.results-section').style.display = 'block';
                }
            }
        });

        // Quick presets
        document.querySelectorAll('.quick-action').forEach(btn => {
            btn.addEventListener('click', () => this.applyPreset(btn.dataset.preset));
        });

        // Templates
        if (this.templateToolSelect) {
            this.templateToolSelect.addEventListener('change', () => this.renderTemplates());
            document.getElementById('copy-command-btn').addEventListener('click', () => this.copyPreview());
            document.getElementById('apply-template').addEventListener('click', () => this.applyTemplateToForm());
            this.renderTemplates();
        }
        
        // History filters
        const historySearch = document.getElementById('history-search');
        const historyStatus = document.getElementById('history-status');
        if (historySearch) {
            historySearch.addEventListener('input', () => this.filterHistory());
            historyStatus.addEventListener('change', () => this.filterHistory());
        }
    }

    handleToolChange(e) {
        // Hide all tool options
        const allOptions = [
            this.nmapOptions, this.niktoOptions, this.nucleiOptions,
            this.dnsreconOptions, this.dnsenumOptions, this.subfinderOptions,
            this.whatwebOptions, this.httpxOptions, this.ffufOptions, this.digOptions
        ];
        
        allOptions.forEach(option => {
            if (option) option.style.display = 'none';
        });
        
        // Show selected tool options
        const selectedTool = e.target.value;
        if (selectedTool) {
            const optionsContainer = document.getElementById(`${selectedTool}-options`);
            if (optionsContainer) {
                optionsContainer.style.display = 'block';
                // Render presets dynamically for the selected tool
                this.renderToolPresets(selectedTool);
            }
        }
    }

    getToolPresets() {
        // Define concise, practical presets per tool
        return {
            nmap: [
                { key: 'nmap_basic', label: 'Temel', set: { 'nmap-tcp': true, 'nmap-version': true } },
                { key: 'nmap_fast', label: 'Hızlı', set: { 'nmap-fast': true, 'nmap-tcp': true } },
                { key: 'nmap_stealth', label: 'Gizli', set: { 'nmap-tcp': true, 'nmap-timing': '-T1', 'nmap-ping-skip': true } },
                { key: 'nmap_full', label: 'Tam Port', set: { 'nmap-tcp': true, 'nmap-version': true, 'nmap-ports': '1-65535' } },
                { key: 'nmap_aggr', label: 'Agresif', set: { 'nmap-aggressive': true, 'nmap-timing': '-T4' } },
            ],
            nikto: [
                { key: 'nikto_basic', label: 'Temel', set: { 'nikto-timeout': 15 } },
                { key: 'nikto_ssl', label: 'SSL', set: { 'nikto-ssl': true, 'nikto-timeout': 20 } },
                { key: 'nikto_stealth', label: 'Gizli', set: { 'nikto-evasion': true, 'nikto-timeout': 30 } },
            ],
            nuclei: [
                { key: 'nuclei_critical', label: 'Critical', set: { 'nuclei-severity': 'critical' } },
                { key: 'nuclei_high', label: 'High+', set: { 'nuclei-severity': 'critical,high' } },
                { key: 'nuclei_web', label: 'Web', set: { 'nuclei-tags': 'xss,sqli,rce,lfi,rfi', 'nuclei-severity': 'critical,high,medium' } },
            ],
            dnsrecon: [
                { key: 'dnsrecon_std', label: 'Standart', set: {} },
                { key: 'dnsrecon_axfr', label: 'AXFR', set: { 'dnsrecon-axfr': true } },
                { key: 'dnsrecon_brute', label: 'Brute', set: { 'dnsrecon-brute': true } },
            ],
            dnsenum: [
                { key: 'dnsenum_basic', label: 'Temel', set: {} },
            ],
            subfinder: [
                { key: 'subfinder_quiet', label: 'Sessiz', set: { 'subfinder-silent': true } },
                { key: 'subfinder_rec', label: 'Özyinelemeli', set: { 'subfinder-recursive': true } },
            ],
            whatweb: [
                { key: 'whatweb_aggr', label: 'Agresif', set: { 'whatweb-aggression': true } },
            ],
            httpx: [
                { key: 'httpx_title', label: 'Başlıklar', set: { 'httpx-title': true } },
                { key: 'httpx_status', label: 'Durum Kodları', set: { 'httpx-status': true } },
                { key: 'httpx_title_status', label: 'Başlık+Kod', set: { 'httpx-title': true, 'httpx-status': true } },
            ],
            ffuf: [
                { key: 'ffuf_dirs', label: 'Dizinler', set: { 'ffuf-wordlist': '/usr/share/wordlists/dirb/common.txt' } },
                { key: 'ffuf_dirs_strict', label: 'Dizinler (200,403)', set: { 'ffuf-wordlist': '/usr/share/wordlists/dirb/common.txt', 'ffuf-mc': true } },
            ],
            dig: [
                { key: 'dig_any', label: 'ANY', set: { 'dig-short': true } },
                { key: 'dig_trace', label: 'Trace', set: { 'dig-trace': true } },
            ]
        };
    }

    renderToolPresets(tool) {
        const container = document.getElementById(`${tool}-options`);
        if (!container) return;

        // Ensure a presets row exists
        let row = container.querySelector('.preset-buttons.dynamic');
        if (!row) {
            row = document.createElement('div');
            row.className = 'preset-buttons dynamic';
            // Insert after section title (h3) if present
            const title = container.querySelector('h3');
            if (title && title.nextSibling) {
                title.parentNode.insertBefore(row, title.nextSibling);
            } else {
                container.prepend(row);
            }
        }

        const presets = this.getToolPresets()[tool] || [];
        row.innerHTML = presets.map(p => `<button type="button" class="btn-preset" data-tool="${tool}" data-preset="${p.key}">${p.label}</button>`).join('');

        // Bind buttons
        row.querySelectorAll('.btn-preset').forEach(btn => {
            btn.onclick = () => this.applyToolPreset(btn.dataset.tool, btn.dataset.preset);
        });
    }

    applyToolPreset(tool, presetKey) {
        const presets = this.getToolPresets();
        const list = presets[tool] || [];
        const preset = list.find(p => p.key === presetKey);
        if (!preset) return;

        const scope = document.getElementById(`${tool}-options`);
        if (!scope) return;

        // Clear existing inputs in the tool section
        scope.querySelectorAll('input[type="checkbox"]').forEach(cb => cb.checked = false);
        scope.querySelectorAll('input[type="text"], input[type="number"]').forEach(input => input.value = '');
        scope.querySelectorAll('select').forEach(select => select.value = '');

        // Apply the preset mapping to inputs
        Object.entries(preset.set).forEach(([name, value]) => {
            const el = scope.querySelector(`[name="${name}"]`);
            if (!el) return;
            if (el.type === 'checkbox') {
                el.checked = !!value;
            } else {
                el.value = value;
            }
        });

        // Focus target for quick usage
        this.targetInput?.focus();
        this.showNotification(`${tool.toUpperCase()} template applied: ${preset.label}`, 'success');
    }

    getAllTemplates() {
        return {
            nmap: [
                { key: 'nmap_fast', title: 'Hızlı Tarama', desc: 'Versiyon tespiti ile hızlı TCP tarama', cmd: 'nmap -sV -T4 {target}' },
                { key: 'nmap_full', title: 'Tam Port', desc: 'Tüm TCP portları, servis tespiti', cmd: 'nmap -p- -sV -T4 {target}' },
                { key: 'nmap_udp', title: 'UDP Top 100', desc: 'Popüler UDP portları', cmd: 'nmap -sU --top-ports 100 {target}' }
            ],
            nikto: [
                { key: 'nikto_basic', title: 'Temel Tarama', desc: 'Hızlı web zafiyet taraması', cmd: 'nikto -h {target}' }
            ],
            nuclei: [
                { key: 'nuclei_critical', title: 'Critical', desc: 'Sadece critical şablonlar', cmd: 'nuclei -u {target} -severity critical -jsonl' },
                { key: 'nuclei_cves', title: 'CVE Avı', desc: 'CVE odaklı tarama', cmd: 'nuclei -u {target} -tags cve -jsonl' }
            ],
            dnsrecon: [
                { key: 'dnsrecon_std', title: 'Standart', desc: 'NS, MX, Zone Transfer denemesi', cmd: 'dnsrecon -d {domain} -t std,axfr' },
                { key: 'dnsrecon_brute', title: 'Subdomain Brute', desc: 'Wordlist ile brute force', cmd: 'dnsrecon -d {domain} -D /path/to/wordlist.txt -t brt' }
            ],
            dnsenum: [
                { key: 'dnsenum_std', title: 'Standart', desc: 'NS, MX, subdomain keşfi', cmd: 'dnsenum {domain}' }
            ],
            dig: [
                { key: 'dig_any', title: 'ANY Sorgu', desc: 'Temel bilgi toplama', cmd: 'dig ANY {domain} +nocmd +noall +answer' },
                { key: 'dig_axfr', title: 'AXFR Denemesi', desc: 'Zone transfer denemesi (NS gerekli)', cmd: 'dig AXFR {domain} @{ns}' }
            ],
            subfinder: [
                { key: 'subfinder_std', title: 'Subdomain Keşfi', desc: 'Pasif kaynaklarla alt alan adları', cmd: 'subfinder -d {domain} -silent' }
            ],
            httpx: [
                { key: 'httpx_probe', title: 'Canlı Host Tespiti', desc: 'Subdomain listesinde probe', cmd: 'httpx -l subs.txt -status-code -title -jsonl' }
            ],
            whatweb: [
                { key: 'whatweb_std', title: 'Tek Host', desc: 'Tek hedef için teknoloji tespiti', cmd: 'whatweb {target} --color=never' }
            ],
            ffuf: [
                { key: 'ffuf_dirs', title: 'Dizin Brute', desc: 'Wordlist ile path brute-force', cmd: 'ffuf -u https://{domain}/FUZZ -w /path/to/wordlist.txt -mc 200,403' }
            ]
        };
    }

    renderTemplates() {
        const tool = this.templateToolSelect.value;
        const all = this.getAllTemplates();
        const list = all[tool] || [];
        this.templateList.innerHTML = list.map(t => `
            <div class="template-card" data-cmd="${t.cmd.replace(/\{/g, '{').replace(/\}/g, '}')}" data-tool="${tool}">
                <div class="title">${t.title}</div>
                <div class="desc">${t.desc}</div>
            </div>
        `).join('');

        // Bind click
        this.templateList.querySelectorAll('.template-card').forEach(card => {
            card.addEventListener('click', () => {
                const cmd = card.getAttribute('data-cmd');
                this.previewCommand.textContent = cmd;
                // Auto-select tool in form
                const tool = card.getAttribute('data-tool');
                if (tool && this.toolSelect) {
                    this.toolSelect.value = tool;
                    this.handleToolChange({ target: { value: tool } });
                }
            });
        });
    }

    copyPreview() {
        const text = this.previewCommand?.textContent || '';
        if (!text || text.includes('şablon')) return;
        navigator.clipboard.writeText(text);
        this.showNotification('Command copied', 'success');
    }

    applyTemplateToForm() {
        const cmd = this.previewCommand?.textContent || '';
        if (!cmd || cmd.includes('şablon')) return;
        
        // Parse tool from command
        const toolMap = {
            'nmap': 'nmap',
            'nikto': 'nikto', 
            'nuclei': 'nuclei',
            'dnsrecon': 'dnsrecon',
            'dnsenum': 'dnsenum',
            'dig': 'dig',
            'subfinder': 'subfinder',
            'httpx': 'httpx',
            'whatweb': 'whatweb',
            'ffuf': 'ffuf'
        };
        
        for (const [cmdStart, toolValue] of Object.entries(toolMap)) {
            if (cmd.startsWith(cmdStart)) {
                this.toolSelect.value = toolValue;
                this.handleToolChange({ target: { value: toolValue } });
                break;
            }
        }
        
        this.targetInput.focus();
        this.showNotification('Template applied to form. Fill in the placeholders.', 'info');
    }

    validateTarget() {
        const target = this.targetInput.value.trim();
        const errorElement = this.targetInput.parentNode.querySelector('.form-error');
        const selectedTool = this.toolSelect.value;
        
        // Remove existing error
        if (errorElement) {
            errorElement.remove();
        }
        this.targetInput.classList.remove('error');
        
        if (!target) return true;
        
        // IP validation
        const ipRegex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
        // CIDR validation  
        const cidrRegex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\/(?:[0-9]|[1-2][0-9]|3[0-2])$/;
        // Domain validation (more flexible for DNS tools)
        const domainRegex = /^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$/;
        // URL validation for web tools
        const urlRegex = /^https?:\/\/(www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b([-a-zA-Z0-9()@:%_\+.~#?&//=]*)$/;
        
        let isValid = false;
        let errorMsg = 'Enter a valid target';
        
        // Tool-specific validation
        const dnsTools = ['dnsrecon', 'dnsenum', 'dig', 'subfinder'];
        const webTools = ['nikto', 'nuclei', 'whatweb', 'httpx', 'ffuf'];
        
        if (dnsTools.includes(selectedTool)) {
            isValid = domainRegex.test(target);
            errorMsg = 'Enter a valid domain for DNS tools (e.g: example.com)';
        } else if (webTools.includes(selectedTool)) {
            isValid = urlRegex.test(target) || domainRegex.test(target) || ipRegex.test(target);
            errorMsg = 'Enter a valid URL, domain or IP for web tools';
        } else {
            // nmap and general tools
            isValid = ipRegex.test(target) || cidrRegex.test(target) || domainRegex.test(target);
            errorMsg = 'Enter a valid IP, domain or CIDR';
        }
        
        if (!isValid) {
            this.targetInput.classList.add('error');
            const error = document.createElement('div');
            error.className = 'form-error';
            error.innerHTML = `<i class="fas fa-exclamation-triangle"></i> ${errorMsg}`;
            this.targetInput.parentNode.appendChild(error);
            return false;
        }
        
        return true;
    }
    
    handleNavigation(e) {
        e.preventDefault();
        const section = e.target.getAttribute('data-section');
        console.log(`Navigating to section: ${section}`);

        // Update active nav
        document.querySelectorAll('.nav-item').forEach(item => item.classList.remove('active'));
        e.target.classList.add('active');

        // Hide all pages
        document.querySelectorAll('.page').forEach(page => page.classList.remove('active'));

        // Show selected page
        const targetPage = document.getElementById(`${section}-page`);
        console.log(`Target page element:`, targetPage);

        if (targetPage) {
            targetPage.classList.add('active');
            console.log(`Added active class to ${section}-page`);

            // Initialize page-specific functionality
            this.initializePage(section);
        } else {
            console.error(`Page element not found: ${section}-page`);
        }
    }
    
    initializePage(section) {
        console.log(`Initializing page: ${section}`);
        switch(section) {
            case 'operations':
                this.initializeOperationsPage();
                break;
            case 'settings':
                this.initializeSettingsPage();
                this.initializeSettingsPageFeatures();
                break;
            case 'vulns':
                this.initializeVulnsPage();
                this.initializeVulnsPageFeatures();
                break;
            case 'recon':
                this.initializeToolPages(section);
                this.initializeOSINTTools();
                break;
            case 'web':
                this.initializeToolPages(section);
                break;
        }
    }
    
    initializeOperationsPage() {
        // Bulk scan functionality
        const bulkScanBtn = document.getElementById('start-bulk-scan');
        if (bulkScanBtn) {
            bulkScanBtn.onclick = () => {
                const targets = document.getElementById('bulk-targets').value.trim();
                const tool = document.getElementById('bulk-tool').value;
                if (targets && tool) {
                    const targetList = targets.split('\n').filter(t => t.trim());
                    this.showNotification(`Starting ${tool} scan for ${targetList.length} targets`, 'info');
                } else {
                    this.showNotification('Select target list and tool', 'error');
                }
            };
        }
        
        // Schedule functionality
        const addScheduleBtn = document.getElementById('add-schedule');
        if (addScheduleBtn) {
            addScheduleBtn.onclick = () => {
                const target = document.getElementById('schedule-target').value;
                const tool = document.getElementById('schedule-tool').value;
                const frequency = document.getElementById('schedule-frequency').value;
                const time = document.getElementById('schedule-time').value;
                
                if (target && tool && frequency && time) {
                    this.showNotification(`Scheduled scan added: ${tool} - ${target} (${frequency} ${time})`, 'success');
                } else {
                    this.showNotification('Fill in all fields', 'error');
                }
            };
        }
    }
    
    initializeSettingsPage() {
        const saveBtn = document.getElementById('save-settings');
        const resetBtn = document.getElementById('reset-settings');
        
        if (saveBtn) {
            saveBtn.onclick = () => {
                this.showNotification('Ayarlar kaydedildi', 'success');
            };
        }
        
        if (resetBtn) {
            resetBtn.onclick = () => {
                if (confirm('Are you sure you want to reset all settings to default?')) {
                    this.showNotification('Settings reset', 'info');
                }
            };
        }
    }
    
    initializeVulnsPage() {
        const searchBtn = document.getElementById('search-cve');
        if (searchBtn) {
            searchBtn.onclick = () => {
                const query = document.getElementById('cve-search-input').value.trim();
                if (query) {
                    this.showNotification(`Searching CVE: ${query}`, 'info');
                    // Simulate search results
                    setTimeout(() => {
                        document.getElementById('cve-results').innerHTML = `
                            <div class="cve-result">
                                <h4>CVE-2023-1234</h4>
                                <p>Example vulnerability description for ${query}</p>
                                <span class="severity critical">Critical</span>
                            </div>
                        `;
                    }, 1000);
                } else {
                    this.showNotification('Arama terimi girin', 'error');
                }
            };
        }
    }
    
    initializeToolPages(section) {
        // Tool card click handlers
        document.querySelectorAll(`#${section}-page .tool-card`).forEach(card => {
            card.onclick = () => {
                const tool = card.getAttribute('data-tool');
                this.showNotification(`${tool} aracı seçildi. Dashboard'a yönlendiriliyorsunuz...`, 'info');
                
                // Switch to dashboard and set tool
                setTimeout(() => {
                    document.querySelector('.nav-item[data-section="dashboard"]').click();
                    if (this.toolSelect) {
                        this.toolSelect.value = tool;
                        this.handleToolChange({ target: { value: tool } });
                        this.targetInput.focus();
                    }
                }, 1000);
            };
        });

        // Initialize page-specific features
        if (section === 'web') {
            this.initializeWebPageFeatures();
        }
    }

    initializeWebPageFeatures() {
        // Tab switching for web analysis
        document.querySelectorAll('.tab-btn').forEach(btn => {
            btn.onclick = () => {
                const tabId = btn.getAttribute('data-tab');
                
                // Update active tab
                document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                
                // Update content
                document.querySelectorAll('.tab-content').forEach(content => {
                    content.classList.remove('active');
                });
                document.getElementById(`${tabId}-tab`).classList.add('active');
            };
        });

        // Copy payload functionality
        document.querySelectorAll('.copy-btn').forEach(btn => {
            btn.onclick = (e) => {
                const payload = e.target.parentNode.querySelector('code').textContent;
                navigator.clipboard.writeText(payload).then(() => {
                    this.showNotification('Payload kopyalandı!', 'success');
                });
            };
        });

        // Proxy start/stop
        const proxyBtn = document.getElementById('start-proxy');
        if (proxyBtn) {
            let proxyRunning = false;
            proxyBtn.onclick = () => {
                proxyRunning = !proxyRunning;
                if (proxyRunning) {
                    proxyBtn.innerHTML = '<i class="fas fa-stop"></i> Proxy Durdur';
                    proxyBtn.classList.remove('btn-primary');
                    proxyBtn.classList.add('btn-secondary');
                    this.showNotification('Web proxy başlatıldı (Port: 8080)', 'success');
                } else {
                    proxyBtn.innerHTML = '<i class="fas fa-play"></i> Proxy Başlat';
                    proxyBtn.classList.remove('btn-secondary');
                    proxyBtn.classList.add('btn-primary');
                    this.showNotification('Web proxy durduruldu', 'info');
                }
            };
        }
    }

    initializeVulnsPageFeatures() {
        // Exploit filtering
        const platformFilter = document.getElementById('exploit-platform');
        const typeFilter = document.getElementById('exploit-type');
        
        if (platformFilter && typeFilter) {
            [platformFilter, typeFilter].forEach(filter => {
                filter.onchange = () => {
                    this.filterExploits();
                };
            });
        }
    }

    filterExploits() {
        const platform = document.getElementById('exploit-platform').value;
        const type = document.getElementById('exploit-type').value;
        
        document.querySelectorAll('.exploit-item').forEach(item => {
            const itemPlatform = item.querySelector('.platform').textContent.toLowerCase();
            const itemType = item.querySelector('.type').textContent.toLowerCase();
            
            const platformMatch = !platform || itemPlatform.includes(platform);
            const typeMatch = !type || itemType.includes(type);
            
            item.style.display = (platformMatch && typeMatch) ? 'block' : 'none';
        });
    }

    initializeSettingsPageFeatures() {
        // Backup functionality
        const createBackupBtn = document.getElementById('create-backup');
        const restoreBackupBtn = document.getElementById('restore-backup');
        const exportSettingsBtn = document.getElementById('export-settings');

        if (createBackupBtn) {
            createBackupBtn.onclick = () => {
                this.showNotification('Yedekleme başlatılıyor...', 'info');
                setTimeout(() => {
                    this.showNotification('Yedekleme tamamlandı!', 'success');
                }, 2000);
            };
        }

        if (restoreBackupBtn) {
            restoreBackupBtn.onclick = () => {
                const input = document.createElement('input');
                input.type = 'file';
                input.accept = '.zip,.tar.gz';
                input.onchange = (e) => {
                    if (e.target.files.length > 0) {
                        this.showNotification('Yedek geri yükleniyor...', 'info');
                        setTimeout(() => {
                            this.showNotification('Yedek başarıyla geri yüklendi!', 'success');
                        }, 3000);
                    }
                };
                input.click();
            };
        }

        if (exportSettingsBtn) {
            exportSettingsBtn.onclick = () => {
                const settings = {
                    theme: document.getElementById('theme-select').value,
                    language: document.getElementById('language-select').value,
                    autoRefresh: document.getElementById('auto-refresh').checked,
                    defaultTimeout: document.getElementById('default-timeout').value,
                    maxConcurrent: document.getElementById('max-concurrent').value
                };
                
                const blob = new Blob([JSON.stringify(settings, null, 2)], 
                    { type: 'application/json' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = 'redops-settings.json';
                a.click();
                URL.revokeObjectURL(url);
                
                this.showNotification('Ayarlar dışa aktarıldı!', 'success');
            };
        }
    }

    async handleScanSubmit(e) {
        e.preventDefault();
        
        const formData = new FormData(this.scanForm);
        const tool = formData.get('tool');
        const target = formData.get('target');
        
        if (!tool || !target) {
            this.showNotification('Please select tool and target', 'error');
            return;
        }
        
        if (!this.validateTarget()) {
            return;
        }
        
        // Collect tool-specific options
        const options = this.collectToolOptions(tool, formData);
        
        try {
            this.startScanBtn.disabled = true;
            this.startScanBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Starting...';
            
            const response = await fetch('/api/scans', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    tool: tool,
                    target: target,
                    options: options
                })
            });
            
            const result = await response.json();
            
            if (response.ok) {
                this.showNotification('Scan started', 'success');
                this.scanForm.reset();
                this.handleToolChange({ target: { value: '' } }); // Hide options
                
                // Connect to WebSocket for real-time updates
                this.connectWebSocket(result.scan_id);
                
                // Refresh scans list
                setTimeout(() => this.loadActiveScans(), 1000);
            } else {
                this.showNotification(result.error || 'Failed to start scan', 'error');
            }
        } catch (error) {
            console.error('Scan submission error:', error);
            this.showNotification('Connection error', 'error');
        } finally {
            this.startScanBtn.disabled = false;
            this.startScanBtn.innerHTML = '<i class="fas fa-play"></i> Start Scan';
        }
    }

    collectToolOptions(tool, formData) {
        const options = {};
        
        // Collect checkboxes and inputs for the selected tool
        const inputs = this.scanForm.querySelectorAll(`#${tool}-options input`);
        inputs.forEach(input => {
            if (input.type === 'checkbox' && input.checked) {
                if (!options.flags) options.flags = [];
                options.flags.push(input.value);
            } else if (input.type === 'text' && input.value) {
                const name = input.name.replace(`${tool}-`, '');
                options[name] = input.value;
            }
        });
        
        return options;
    }

    async loadActiveScans() {
        try {
            const response = await fetch('/api/scans');
            const data = await response.json();
            
            this.renderActiveScans(data.scans || []);
            this.updateKpis(data.scans || []);
            this.renderHistory(data.scans || []);
        } catch (error) {
            console.error('Failed to load active scans:', error);
        }
    }

    renderActiveScans(scans) {
        const activeScans = scans.filter(scan => 
            scan.status === 'pending' || scan.status === 'running'
        );
        const completedScans = scans.filter(scan => 
            scan.status === 'completed' || scan.status === 'failed'
        );
        
        // Render active scans
        if (activeScans.length === 0) {
            this.activeScansContainer.innerHTML = `
                <div class="no-scans">
                    <i class="fas fa-info-circle"></i>
                    <p>No active scans yet</p>
                </div>
            `;
        } else {
            this.activeScansContainer.innerHTML = activeScans.map(scan => 
                this.createScanItem(scan)
            ).join('');
        }
        
        // Render completed scans
        if (completedScans.length === 0) {
            this.resultsContainer.innerHTML = `
                <div class="no-results">
                    <i class="fas fa-info-circle"></i>
                    <p>No completed scans yet</p>
                </div>
            `;
        } else {
            this.resultsContainer.innerHTML = completedScans.map(scan => 
                this.createScanItem(scan)
            ).join('');
        }
        
        // Update stored scans
        scans.forEach(scan => {
            this.activeScans.set(scan.scan_id, scan);
        });
    }

    updateKpis(scans) {
        const total = scans.length;
        const running = scans.filter(s => s.status === 'running' || s.status === 'pending').length;
        const completed = scans.filter(s => s.status === 'completed').length;
        const failed = scans.filter(s => s.status === 'failed').length;
        if (this.kpiTotal) this.kpiTotal.textContent = total;
        if (this.kpiRunning) this.kpiRunning.textContent = running;
        if (this.kpiCompleted) this.kpiCompleted.textContent = completed;
        if (this.kpiFailed) this.kpiFailed.textContent = failed;
    }

    renderHistory(scans) {
        if (!this.historyTbody) return;
        this.allScans = scans; // Store for filtering
        this.filterHistory();
    }
    
    filterHistory() {
        if (!this.allScans || !this.historyTbody) return;
        
        const searchTerm = document.getElementById('history-search')?.value.toLowerCase() || '';
        const statusFilter = document.getElementById('history-status')?.value || '';
        
        let filtered = this.allScans.filter(scan => {
            const matchesSearch = !searchTerm || 
                scan.target.toLowerCase().includes(searchTerm) || 
                scan.tool.toLowerCase().includes(searchTerm);
            const matchesStatus = !statusFilter || scan.status === statusFilter;
            return matchesSearch && matchesStatus;
        });
        
        const rows = filtered.slice().reverse().map(s => `
            <tr onclick="app.openScanModal('${s.scan_id}')" style="cursor: pointer;">
                <td>${s.scan_id.substring(0, 8)}…</td>
                <td>${s.tool.toUpperCase()}</td>
                <td>${s.target}</td>
                <td><span class="scan-status status-${s.status}">${this.getStatusText(s.status)}</span></td>
                <td>${new Date(s.started_at).toLocaleString('en-US')}</td>
                <td>${s.completed_at ? new Date(s.completed_at).toLocaleString('en-US') : '-'}</td>
            </tr>
        `).join('');
        
        this.historyTbody.innerHTML = rows || '<tr><td colspan="6" style="color: var(--text-secondary); text-align:center;">No records found</td></tr>';
    }

    applyPreset(preset) {
        // Reset form
        this.scanForm.reset();
        this.handleToolChange({ target: { value: '' } });
        
        switch (preset) {
            case 'nmap-fast':
                this.toolSelect.value = 'nmap';
                this.handleToolChange({ target: { value: 'nmap' } });
                this.targetInput.focus();
                document.querySelector('input[name="nmap-version"]').checked = true;
                break;
            case 'nmap-full':
                this.toolSelect.value = 'nmap';
                this.handleToolChange({ target: { value: 'nmap' } });
                document.getElementById('nmap-ports').value = '1-65535';
                document.querySelector('input[name="nmap-version"]').checked = true;
                break;
            case 'nikto-quick':
                this.toolSelect.value = 'nikto';
                this.handleToolChange({ target: { value: 'nikto' } });
                break;
            case 'nuclei-critical':
                this.toolSelect.value = 'nuclei';
                this.handleToolChange({ target: { value: 'nuclei' } });
                document.querySelector('input[name="nuclei-critical"]').checked = true;
                break;
        }
    }

    createScanItem(scan) {
        const startTime = new Date(scan.started_at).toLocaleString('en-US');
        const statusClass = `status-${scan.status}`;
        const progress = (typeof scan.progress === 'number' && !isNaN(scan.progress)) ? scan.progress : (scan.status === 'completed' ? 100 : 0);
        
        return `
            <div class="scan-item" onclick="app.openScanModal('${scan.scan_id}')">
                <div class="scan-item-header">
                    <span class="scan-tool">${scan.tool.toUpperCase()}</span>
                    <span class="scan-status ${statusClass}">${this.getStatusText(scan.status)}</span>
                </div>
                <div class="scan-target">${scan.target}</div>
                <div class="progress-bar">
                    <div class="progress-fill" style="width: ${progress}%"></div>
                </div>
                <div style="font-size: 12px; color: var(--text-secondary); margin-top: 5px;">
                    ${startTime} • ${progress}%
                </div>
            </div>
        `;
    }

    getStatusText(status) {
        const statusMap = {
            'pending': 'Pending',
            'running': 'Running',
            'completed': 'Completed',
            'failed': 'Failed'
        };
        return statusMap[status] || status;
    }

    async openScanModal(scanId) {
        console.log('Opening scan modal for:', scanId);
        this.currentScanId = scanId;
        const scan = this.activeScans.get(scanId);
        
        if (!scan) {
            // Fetch scan details if not in local storage
            try {
                console.log('Fetching scan details from API');
                const response = await fetch(`/api/scans/${scanId}`);
                const scanData = await response.json();
                console.log('Fetched scan data:', scanData);
                this.activeScans.set(scanId, scanData);
                this.openScanModal(scanId);
                return;
            } catch (error) {
                console.error('Failed to fetch scan details:', error);
                this.showNotification('Tarama detayları alınamadı', 'error');
                return;
            }
        }
        
        console.log('Scan data:', scan);
        
        // Update modal content
        this.modalTitle.textContent = `${scan.tool.toUpperCase()} Scan Details`;
        this.modalTool.textContent = scan.tool.toUpperCase();
        this.modalTarget.textContent = scan.target;
        this.modalStatus.textContent = this.getStatusText(scan.status);
        const modalProgress = (typeof scan.progress === 'number' && !isNaN(scan.progress)) ? scan.progress : (scan.status === 'completed' ? 100 : 0);
        this.modalProgress.style.width = `${modalProgress}%`;
        this.modalProgressText.textContent = `${modalProgress}%`;
        
        // Clear logs
        this.logsContainer.innerHTML = '<div class="log-entry"><span class="timestamp">Waiting...</span></div>';
        
        // Show/hide results section
        console.log('Scan status:', scan.status);
        if (scan.status === 'completed' || scan.status === 'failed') {
            console.log('Loading completed scan output');
            this.resultsSection.style.display = 'block';
            this.loadScanResults(scanId);
            // For completed/failed scans, load output directly from API
            this.loadCompletedScanOutput(scanId);
        } else {
            console.log('Connecting to WebSocket for running scan');
            this.resultsSection.style.display = 'none';
            // Connect to WebSocket only for running scans
            if (!this.websockets.has(scanId)) {
                this.connectWebSocket(scanId);
            }
        }
        
        // Show modal
        console.log('Showing modal');
        this.modal.style.display = 'block';
    }

    closeModal() {
        this.modal.style.display = 'none';
        this.currentScanId = null;
    }

    async loadCompletedScanOutput(scanId) {
        try {
            console.log('Loading completed scan output for:', scanId);
            const response = await fetch(`/api/scans/${scanId}`);
            const scanData = await response.json();
            console.log('Scan data received:', scanData);
            
            // Clear waiting message
            this.logsContainer.innerHTML = '';
            
            // Display the output directly - NO FILTERING
            if (scanData.output) {
                console.log('Raw output length:', scanData.output.length);
                console.log('Raw output preview:', scanData.output.substring(0, 200));
                
                // Create a single log entry with ALL output - NO FILTERING
                const logEntry = document.createElement('div');
                logEntry.className = 'log-entry';
                logEntry.innerHTML = `
                    <span class="timestamp">${new Date().toLocaleTimeString('tr-TR')}</span>
                    <span class="log-message">${this.escapeHtml(scanData.output)}</span>
                `;
                
                this.logsContainer.appendChild(logEntry);
                this.logsContainer.scrollTop = this.logsContainer.scrollHeight;
                
                console.log('Output displayed in logs container - length:', scanData.output.length);
            } else {
                console.log('No output data found');
                this.addLogEntry({
                    timestamp: new Date().toISOString(),
                    type: 'info',
                    message: 'No output found'
                });
            }
            
            // Show completion message
            this.addLogEntry({
                timestamp: new Date().toISOString(),
                type: scanData.status === 'completed' ? 'completed' : 'failed',
                message: `Scan ${scanData.status === 'completed' ? 'completed' : 'failed'}`
            });
            
        } catch (error) {
            console.error('Failed to load completed scan output:', error);
            this.addLogEntry({
                timestamp: new Date().toISOString(),
                type: 'error',
                message: 'Failed to load results: ' + error.message
            });
        }
    }

    connectWebSocket(scanId) {
        if (this.websockets.has(scanId)) return;
        
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const wsUrl = `${protocol}//${window.location.host}/ws/${scanId}`;
        
        try {
            const ws = new WebSocket(wsUrl);
            
            ws.onopen = () => {
                console.log(`WebSocket connected for scan ${scanId}`);
                this.updateConnectionStatus(true);
            };
            
            ws.onmessage = (event) => {
                const logData = JSON.parse(event.data);
                console.log('WebSocket message received:', logData); // Debug log
                this.handleLogMessage(scanId, logData);
            };
            
            ws.onclose = () => {
                console.log(`WebSocket disconnected for scan ${scanId}`);
                this.websockets.delete(scanId);
                this.updateConnectionStatus(false);
            };
            
            ws.onerror = (error) => {
                console.error(`WebSocket error for scan ${scanId}:`, error);
                this.updateConnectionStatus(false);
            };
            
            this.websockets.set(scanId, ws);
        } catch (error) {
            console.error('WebSocket connection failed:', error);
            this.updateConnectionStatus(false);
        }
    }

    handleLogMessage(scanId, logData) {
        // Update scan progress if this is the current modal
        if (this.currentScanId === scanId && this.modal.style.display === 'block') {
            if (logData.type === 'progress') {
                const p = (typeof logData.progress === 'number' && !isNaN(logData.progress)) ? logData.progress : 0;
                this.modalProgress.style.width = `${p}%`;
                this.modalProgressText.textContent = `${p}%`;
            }
            
            if (logData.type === 'status') {
                // Update status
                const scan = this.activeScans.get(scanId);
                if (scan) {
                    scan.status = logData.status || scan.status;
                    this.modalStatus.textContent = this.getStatusText(scan.status);
                }
            }
            
            if (logData.type === 'completed' || logData.type === 'failed') {
                this.resultsSection.style.display = 'block';
                this.loadScanResults(scanId);
            }
            
            // Add log entry for all message types, including 'output'
            this.addLogEntry(logData);
        }
        
        // Update local scan data
        const scan = this.activeScans.get(scanId);
        if (scan) {
            if (logData.progress !== undefined) {
                scan.progress = (typeof logData.progress === 'number' && !isNaN(logData.progress)) ? logData.progress : scan.progress;
            }
            if (logData.type === 'completed' || logData.type === 'failed') {
                scan.status = logData.type;
                scan.progress = 100;
            }
        }
        
        // Refresh the scans list periodically
        if (logData.type === 'completed' || logData.type === 'status') {
            setTimeout(() => this.loadActiveScans(), 1000);
        }
    }

    addLogEntry(logData) {
        console.log('Adding log entry:', logData);
        console.log('logsContainer element:', this.logsContainer);
        
        if (!this.logsContainer) {
            console.error('logsContainer is null!');
            return;
        }
        
        if (this.logsContainer.children.length === 1 && 
            this.logsContainer.children[0].textContent.includes('Waiting')) {
            console.log('Clearing waiting message');
            this.logsContainer.innerHTML = '';
        }
        
        const timestamp = new Date(logData.timestamp || Date.now()).toLocaleTimeString('en-US');
        const logClass = logData.type === 'error' ? 'log-error' : 
                        logData.type === 'completed' ? 'log-success' : 
                        logData.type === 'progress' ? 'log-warning' : '';
        const message = logData.data || logData.message || '';
        
        console.log('Creating log entry with message:', message);
        
        const logEntry = document.createElement('div');
        logEntry.className = 'log-entry';
        logEntry.innerHTML = `
            <span class="timestamp">${timestamp}</span>
            <span class="log-message ${logClass}">${this.escapeHtml(message)}</span>
        `;
        
        console.log('Appending log entry to container');
        this.logsContainer.appendChild(logEntry);
        this.logsContainer.scrollTop = this.logsContainer.scrollHeight;
        console.log('Log entry added, container now has', this.logsContainer.children.length, 'children');
    }

    escapeHtml(text) {
        if (!text) return '';
        const map = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' };
        return text.replace(/[&<>"']/g, m => map[m]);
    }

    handlePresetClick(preset) {
        const presets = {
            // Nmap presets
            'nmap-basic': {
                'nmap-tcp': true,
                'nmap-version': true
            },
            'nmap-aggressive': {
                'nmap-aggressive': true,
                'nmap-timing': '-T4'
            },
            'nmap-stealth': {
                'nmap-tcp': true,
                'nmap-timing': '-T1',
                'nmap-ping-skip': true
            },
            'nmap-service': {
                'nmap-tcp': true,
                'nmap-version': true,
                'nmap-scripts': true,
                'nmap-timing': '-T3'
            },
            
            // Nikto presets
            'nikto-basic': {
                'nikto-timeout': 15
            },
            'nikto-ssl': {
                'nikto-ssl': true,
                'nikto-timeout': 20
            },
            'nikto-stealth': {
                'nikto-evasion': true,
                'nikto-timeout': 30
            },
            
            // Nuclei presets
            'nuclei-critical': {
                'nuclei-severity': 'critical'
            },
            'nuclei-high': {
                'nuclei-severity': 'critical,high'
            },
            'nuclei-web': {
                'nuclei-tags': 'xss,sqli,rce,lfi,rfi',
                'nuclei-severity': 'critical,high,medium'
            },
            'nuclei-network': {
                'nuclei-tags': 'network,tcp,udp,ssh,ftp',
                'nuclei-severity': 'critical,high'
            }
        };

        const config = presets[preset];
        if (!config) return;

        // Clear existing selections first
        const currentTool = this.toolSelect.value;
        const toolOptions = document.getElementById(`${currentTool}-options`);
        if (!toolOptions) return;

        // Clear all checkboxes and inputs in current tool options
        toolOptions.querySelectorAll('input[type="checkbox"]').forEach(cb => cb.checked = false);
        toolOptions.querySelectorAll('input[type="text"], input[type="number"]').forEach(input => input.value = '');
        toolOptions.querySelectorAll('select').forEach(select => select.value = '');

        // Apply preset configuration
        Object.entries(config).forEach(([key, value]) => {
            const element = document.querySelector(`[name="${key}"]`);
            if (element) {
                if (element.type === 'checkbox') {
                    element.checked = !!value;
                } else {
                    element.value = value;
                }
            }
        });

        // Visual feedback
        this.showNotification(`${preset.replace('-', ' ').toUpperCase()} preset applied`, 'success');
    }

    async loadScanResults(scanId) {
        try {
            const response = await fetch(`/api/scans/${scanId}`);
            const results = await response.json();
            
            if (response.ok) {
                // Show full backend object for now (command, output, error, etc.)
                this.resultsContent.textContent = JSON.stringify(results, null, 2);
            } else {
                this.resultsContent.textContent = 'Results not ready yet';
            }
        } catch (error) {
            console.error('Failed to load results:', error);
            this.resultsContent.textContent = 'Failed to load results';
        }
    }

    downloadResults() {
        if (!this.currentScanId) return;
        
        const scan = this.activeScans.get(this.currentScanId);
        if (!scan) return;
        
        const content = this.resultsContent.textContent;
        const blob = new Blob([content], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        
        const a = document.createElement('a');
        a.href = url;
        a.download = `redops-${scan.tool}-${scan.target}-${new Date().toISOString().split('T')[0]}.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }
    
    async clearScans() {
        if (!confirm('Are you sure you want to clear all completed scan history?')) {
            return;
        }
        
        try {
            const response = await fetch('/api/scans', {
                method: 'DELETE',
                headers: {
                    'Content-Type': 'application/json'
                }
            });
            
            if (response.ok) {
                this.showNotification('Scan history cleared', 'success');
                this.loadActiveScans();
            } else {
                throw new Error('Failed to clear scans');
            }
        } catch (error) {
            console.error('Clear scans error:', error);
            this.showNotification('Error occurred while clearing scan history', 'error');
        }
    }

    updateConnectionStatus(connected) {
        // Connection badge removed by user request
    }

    startPeriodicUpdates() {
        // Update scans list every 10 seconds
        setInterval(() => {
            this.loadActiveScans();
        }, 10000);
    }

    showNotification(message, type = 'info', duration = 3000) {
        // Remove existing notifications of same type
        document.querySelectorAll(`.notification-${type}`).forEach(n => n.remove());
        
        // Create notification element
        const notification = document.createElement('div');
        notification.className = `notification notification-${type}`;
        notification.innerHTML = `
            <i class="fas fa-${type === 'success' ? 'check-circle' : 
                              type === 'error' ? 'exclamation-circle' : 
                              type === 'warning' ? 'exclamation-triangle' :
                              'info-circle'}"></i>
            <span>${message}</span>
            <button class="notification-close" onclick="this.parentElement.remove()">
                <i class="fas fa-times"></i>
            </button>
        `;
        
        // Add to document
        document.body.appendChild(notification);
        
        // Auto remove
        if (duration > 0) {
            setTimeout(() => {
                if (notification.parentNode) {
                    notification.style.opacity = '0';
                    notification.style.transform = 'translateX(100%)';
                    setTimeout(() => notification.remove(), 300);
                }
            }, duration);
        }
    }

    initializeOSINTTools() {
        console.log('Initializing OSINT tools...');
        
        // Email Discovery
        this.initializeEmailDiscovery();
        
        // Social Media Discovery
        this.initializeSocialMediaDiscovery();
        
        // SSL Certificate Info
        this.initializeSSLCertificateInfo();
        
        // WHOIS Lookup
        this.initializeWHOISLookup();
        
        console.log('OSINT tools initialization completed');
    }

    initializeEmailDiscovery() {
        console.log('Initializing email discovery...');
        // Find elements by their IDs
        const domainInput = document.getElementById('email-domain');
        const searchBtn = document.getElementById('email-search-btn');
        
        if (!domainInput || !searchBtn) {
            console.log('Email discovery elements not found:', {
                domainInput: !!domainInput,
                searchBtn: !!searchBtn
            });
            return;
        }
        
        const emailForm = domainInput.closest('.osint-card');
        const resultsContainer = emailForm.querySelector('.osint-results');
        
        console.log('Email discovery elements found:', {
            domainInput: !!domainInput,
            searchBtn: !!searchBtn,
            emailForm: !!emailForm,
            resultsContainer: !!resultsContainer
        });
        
        if (searchBtn && domainInput) {
            searchBtn.onclick = async () => {
                const domain = domainInput.value.trim();
                if (!domain) {
                    this.showNotification('Enter domain address', 'error');
                    return;
                }
                
                try {
                    searchBtn.disabled = true;
                    searchBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Aranıyor...';
                    
                    const response = await fetch('/api/osint/email-discovery', {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json'
                        },
                        body: JSON.stringify({ domain: domain })
                    });
                    
                    const data = await response.json();
                    
                    if (response.ok) {
                        resultsContainer.innerHTML = data.emails.map(email => 
                            `<div class="result-item">${email}</div>`
                        ).join('');
                        this.showNotification(`${data.count} email addresses found`, 'success');
                    } else {
                        throw new Error(data.detail || 'Email discovery failed');
                    }
                } catch (error) {
                    console.error('Email discovery error:', error);
                    this.showNotification('Error occurred during email discovery', 'error');
                } finally {
                    searchBtn.disabled = false;
                    searchBtn.innerHTML = 'Search';
                }
            };
        }
    }

    initializeSocialMediaDiscovery() {
        // Find the social media card by looking for the social-links class
        const socialCard = document.querySelector('.osint-card .social-links')?.closest('.osint-card');
        if (!socialCard) return;
        
        // Add input field for target
        const socialLinks = socialCard.querySelector('.social-links');
        if (socialLinks) {
            const inputContainer = document.createElement('div');
            inputContainer.className = 'osint-form';
            inputContainer.innerHTML = `
                <input type="text" placeholder="Organizasyon adı veya domain" id="social-target">
                <button class="btn-secondary" id="social-search-btn">Ara</button>
            `;
            socialLinks.parentNode.insertBefore(inputContainer, socialLinks);
            
            const searchBtn = document.getElementById('social-search-btn');
            const targetInput = document.getElementById('social-target');
            
            searchBtn.onclick = async () => {
                const target = targetInput.value.trim();
                if (!target) {
                    this.showNotification('Hedef girin', 'error');
                    return;
                }
                
                try {
                    searchBtn.disabled = true;
                    searchBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Aranıyor...';
                    
                    const response = await fetch('/api/osint/social-media', {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json'
                        },
                        body: JSON.stringify({ target: target })
                    });
                    
                    const data = await response.json();
                    
                    if (response.ok) {
                        socialLinks.innerHTML = data.profiles.map(profile => {
                            const iconClass = profile.platform.toLowerCase() === 'linkedin' ? 'fab fa-linkedin' :
                                            profile.platform.toLowerCase() === 'twitter' ? 'fab fa-twitter' :
                                            profile.platform.toLowerCase() === 'github' ? 'fab fa-github' :
                                            profile.platform.toLowerCase() === 'instagram' ? 'fab fa-instagram' : 'fas fa-globe';
                            
                            return `<a href="${profile.url}" target="_blank" class="social-link ${profile.found ? 'found' : 'not-found'}">
                                <i class="${iconClass}"></i> ${profile.platform}
                                ${profile.found ? '<i class="fas fa-check"></i>' : '<i class="fas fa-times"></i>'}
                            </a>`;
                        }).join('');
                        this.showNotification('Sosyal medya profilleri güncellendi', 'success');
                    } else {
                        throw new Error(data.detail || 'Sosyal medya keşfi başarısız');
                    }
                } catch (error) {
                    console.error('Social media discovery error:', error);
                    this.showNotification('Sosyal medya keşfi sırasında hata oluştu', 'error');
                } finally {
                    searchBtn.disabled = false;
                    searchBtn.innerHTML = 'Search';
                }
            };
        }
    }

    initializeSSLCertificateInfo() {
        // Find the SSL card by looking for the ssl-info class
        const sslCard = document.querySelector('.osint-card .ssl-info')?.closest('.osint-card');
        if (!sslCard) return;
        
        // Add input field for domain
        const sslInfo = sslCard.querySelector('.ssl-info');
        if (sslInfo) {
            const inputContainer = document.createElement('div');
            inputContainer.className = 'osint-form';
            inputContainer.innerHTML = `
                <input type="text" placeholder="Domain adresi" id="ssl-domain">
                <button class="btn-secondary" id="ssl-search-btn">Sertifika Bilgisi Al</button>
            `;
            sslInfo.parentNode.insertBefore(inputContainer, sslInfo);
            
            const searchBtn = document.getElementById('ssl-search-btn');
            const domainInput = document.getElementById('ssl-domain');
            
            searchBtn.onclick = async () => {
                const domain = domainInput.value.trim();
                if (!domain) {
                    this.showNotification('Enter domain address', 'error');
                    return;
                }
                
                try {
                    searchBtn.disabled = true;
                    searchBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Alınıyor...';
                    
                    const response = await fetch('/api/osint/ssl-info', {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json'
                        },
                        body: JSON.stringify({ domain: domain })
                    });
                    
                    const data = await response.json();
                    
                    if (response.ok) {
                        sslInfo.innerHTML = `
                            <div class="ssl-item">
                                <span class="ssl-label">Issuer:</span>
                                <span class="ssl-value">${data.issuer}</span>
                            </div>
                            <div class="ssl-item">
                                <span class="ssl-label">Valid Until:</span>
                                <span class="ssl-value">${new Date(data.valid_until).toLocaleDateString('tr-TR')}</span>
                            </div>
                            <div class="ssl-item">
                                <span class="ssl-label">SANs:</span>
                                <span class="ssl-value">${data.subject_alt_names.join(', ')}</span>
                            </div>
                            <div class="ssl-item">
                                <span class="ssl-label">Key Size:</span>
                                <span class="ssl-value">${data.key_size} bits</span>
                            </div>
                        `;
                        this.showNotification('SSL sertifika bilgileri alındı', 'success');
                    } else {
                        throw new Error(data.detail || 'SSL bilgisi alınamadı');
                    }
                } catch (error) {
                    console.error('SSL info error:', error);
                    this.showNotification('SSL sertifika bilgisi alınırken hata oluştu', 'error');
                } finally {
                    searchBtn.disabled = false;
                    searchBtn.innerHTML = 'Sertifika Bilgisi Al';
                }
            };
        }
    }

    initializeWHOISLookup() {
        // Add WHOIS lookup card to OSINT section
        const osintGrid = document.querySelector('.osint-grid');
        if (osintGrid) {
            const whoisCard = document.createElement('div');
            whoisCard.className = 'osint-card';
            whoisCard.innerHTML = `
                <h3><i class="fas fa-search"></i> WHOIS Bilgisi</h3>
                <div class="osint-form">
                    <input type="text" placeholder="domain.com" id="whois-domain">
                    <button class="btn-secondary" id="whois-search-btn">WHOIS Sorgula</button>
                </div>
                <div class="whois-results" id="whois-results">
                    <div class="no-results">WHOIS sorgusu yapın</div>
                </div>
            `;
            osintGrid.appendChild(whoisCard);
            
            const searchBtn = document.getElementById('whois-search-btn');
            const domainInput = document.getElementById('whois-domain');
            const resultsContainer = document.getElementById('whois-results');
            
            searchBtn.onclick = async () => {
                const domain = domainInput.value.trim();
                if (!domain) {
                    this.showNotification('Enter domain address', 'error');
                    return;
                }
                
                try {
                    searchBtn.disabled = true;
                    searchBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Sorgulanıyor...';
                    
                    const response = await fetch('/api/osint/whois', {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json'
                        },
                        body: JSON.stringify({ domain: domain })
                    });
                    
                    const data = await response.json();
                    
                    if (response.ok) {
                        resultsContainer.innerHTML = `
                            <div class="whois-item">
                                <span class="whois-label">Registrar:</span>
                                <span class="whois-value">${data.registrar}</span>
                            </div>
                            <div class="whois-item">
                                <span class="whois-label">Creation Date:</span>
                                <span class="whois-value">${new Date(data.creation_date).toLocaleDateString('tr-TR')}</span>
                            </div>
                            <div class="whois-item">
                                <span class="whois-label">Expiration Date:</span>
                                <span class="whois-value">${new Date(data.expiration_date).toLocaleDateString('tr-TR')}</span>
                            </div>
                            <div class="whois-item">
                                <span class="whois-label">Name Servers:</span>
                                <span class="whois-value">${data.name_servers.join(', ')}</span>
                            </div>
                            <div class="whois-item">
                                <span class="whois-label">Registrant:</span>
                                <span class="whois-value">${data.registrant.name} (${data.registrant.country})</span>
                            </div>
                        `;
                        this.showNotification('WHOIS bilgileri alındı', 'success');
                    } else {
                        throw new Error(data.detail || 'WHOIS sorgusu başarısız');
                    }
                } catch (error) {
                    console.error('WHOIS lookup error:', error);
                    this.showNotification('WHOIS sorgusu sırasında hata oluştu', 'error');
                } finally {
                    searchBtn.disabled = false;
                    searchBtn.innerHTML = 'WHOIS Sorgula';
                }
            };
        }
    }
}

// Initialize app when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    window.app = new RedOpsApp();
});

// Add notification styles
const notificationStyles = `
.notification {
    position: fixed;
    top: 20px;
    right: 20px;
    background: rgba(17, 17, 22, 0.95);
    color: var(--text-primary);
    padding: 15px 20px;
    border-radius: var(--border-radius);
    box-shadow: 0 10px 30px rgba(0,0,0,0.4);
    backdrop-filter: blur(10px);
    display: flex;
    align-items: center;
    gap: 10px;
    z-index: 2000;
    animation: slideIn 0.3s ease;
    border: 1px solid rgba(255,255,255,0.1);
    min-width: 300px;
    max-width: 400px;
    transition: all 0.3s ease;
}

.notification-success {
    border-left: 4px solid var(--success-color);
}

.notification-error {
    border-left: 4px solid var(--error-color);
}

.notification-warning {
    border-left: 4px solid var(--warning-color);
}

.notification-info {
    border-left: 4px solid var(--accent-color);
}

.notification-close {
    background: none;
    border: none;
    color: var(--text-secondary);
    cursor: pointer;
    padding: 4px;
    border-radius: 4px;
    transition: all 0.2s ease;
    margin-left: auto;
}

.notification-close:hover {
    background: rgba(255,255,255,0.1);
    color: var(--text-primary);
}

@keyframes slideIn {
    from { transform: translateX(100%); opacity: 0; }
    to { transform: translateX(0); opacity: 1; }
}
`;

// Inject notification styles
const styleSheet = document.createElement('style');
styleSheet.textContent = notificationStyles;
document.head.appendChild(styleSheet);
