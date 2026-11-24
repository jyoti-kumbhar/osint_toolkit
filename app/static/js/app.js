/**
 * OSINT Toolkit — Alpine.js Dashboard Controller
 * Phase 1: UI Shell, Tabs, Tool Cards, Result Panels, Report Basket
 */

document.addEventListener('alpine:init', () => {
  Alpine.data('osintApp', () => ({
    // Navigation & Filtering
    activeTab: 'domain',
    searchQuery: '',
    currentLang: 'en',
    
    // UI Modals & Drawers
    activeModal: null,
    showDisclaimer: false,
    showReportDrawer: false,
    copyFeedback: null,

    // Report basket
    reportItems: [],

    // Inputs per tool
    inputs: {
      ipwhois: '8.8.8.8',
      whois: 'github.com',
      holehe: 'target@example.com',
      sherlock: 'johndoe',
      maigret: 'johndoe',
      phoneinfoga: '+14155552671',
      theharvester: 'example.com',
      dns: 'cloudflare.com'
    },

    // Results state per tool
    results: {},

    // Tools registry
    tools: [
      {
        id: 'ipwhois',
        name: 'IPWhois (RDAP)',
        category: 'domain',
        description: 'Retrieve and parse WHOIS & RDAP data for IPv4 and IPv6 addresses.',
        placeholder: '8.8.8.8',
        logo: '/static/logos/ipwhois.svg',
        installed: true,
        repo: 'https://github.com/secynic/ipwhois',
        license: 'BSD-2-Clause',
        details: 'Performs passive RDAP and WHOIS lookups querying regional registries (ARIN, RIPE, APNIC, LACNIC, AFRINIC). Completely passive — does not touch target IP.'
      },
      {
        id: 'whois',
        name: 'Domain WHOIS',
        category: 'domain',
        description: 'Extract registrar, registration dates, status, and nameservers for domains.',
        placeholder: 'github.com',
        logo: '/static/logos/whois.svg',
        installed: true,
        repo: 'https://github.com/richardpenman/whois',
        license: 'MIT',
        details: 'Pure passive WHOIS query to TLD and registrar servers. Parses creation date, expiry date, status flags, registrar info, and name servers.'
      },
      {
        id: 'dns',
        name: 'DNS Records',
        category: 'domain',
        description: 'Passive DNS resolver querying A, AAAA, MX, TXT, NS, and CNAME records.',
        placeholder: 'cloudflare.com',
        logo: '/static/logos/dns.svg',
        installed: true,
        repo: 'https://github.com/rthalley/dnspython',
        license: 'ISC',
        details: 'Queries public nameservers to resolve DNS record sets without touching or alerting target host.'
      },
      {
        id: 'theharvester',
        name: 'theHarvester',
        category: 'domain',
        description: 'Gather subdomains, public emails, virtual hosts from passive search engines.',
        placeholder: 'example.com',
        logo: '/static/logos/theharvester.svg',
        installed: true,
        repo: 'https://github.com/laramies/theHarvester',
        license: 'GPL-2.0',
        details: 'Passive reconnaissance using DuckDuckGo, Bing, Baidu, and certificate transparency logs.'
      },
      {
        id: 'holehe',
        name: 'Holehe',
        category: 'email',
        description: 'Checks which online services and platforms an email address is registered on.',
        placeholder: 'target@example.com',
        logo: '/static/logos/holehe.svg',
        installed: false,
        repo: 'https://github.com/megadose/holehe',
        license: 'GPL-3.0',
        details: 'Uses forgotten password and public signup endpoints to test 120+ platforms passively without sending emails or alerting user.'
      },
      {
        id: 'sherlock',
        name: 'Sherlock',
        category: 'person',
        description: 'Hunt down social media profiles by username across 300+ social networks.',
        placeholder: 'username',
        logo: '/static/logos/sherlock.svg',
        installed: true,
        repo: 'https://github.com/sherlock-project/sherlock',
        license: 'MIT',
        details: 'Queries public profile URL responses across social networks. Fully passive HTTP checks.'
      },
      {
        id: 'maigret',
        name: 'Maigret',
        category: 'person',
        description: 'Advanced username dossier collector searching across 2,500+ sites and communities.',
        placeholder: 'username',
        logo: '/static/logos/sherlock.svg',
        installed: false,
        repo: 'https://github.com/soxoj/maigret',
        license: 'MIT',
        details: 'Fork of Sherlock with deep parsing of public pages to extract linked profiles, tags, and IDs.'
      },
      {
        id: 'phoneinfoga',
        name: 'PhoneInfoga',
        category: 'phone',
        description: 'Passive international phone number reconnaissance, carrier detection, and footprinting.',
        placeholder: '+14155552671',
        logo: '/static/logos/phoneinfoga.svg',
        installed: false,
        repo: 'https://github.com/sundowndev/phoneinfoga',
        license: 'GPL-3.0',
        details: 'Extracts international dial code, carrier, line type (mobile/landline/voip), and searches public footprints.'
      }
    ],

    get filteredTools() {
      return this.tools.filter(tool => {
        const matchesTab = this.activeTab === 'all' || tool.category === this.activeTab;
        const matchesSearch = !this.searchQuery || 
          tool.name.toLowerCase().includes(this.searchQuery.toLowerCase()) ||
          tool.description.toLowerCase().includes(this.searchQuery.toLowerCase());
        return matchesTab && matchesSearch;
      });
    },

    get isReportEmpty() {
      return this.reportItems.length === 0;
    },

    init() {
      // Initialize results objects
      this.tools.forEach(t => {
        this.results[t.id] = {
          state: 'idle', // 'idle' | 'running' | 'success' | 'error'
          duration: 0,
          findings: [],
          raw: '',
          showRaw: false,
          addedToReport: false
        };
      });
    },

    switchTab(tab) {
      this.activeTab = tab;
    },

    setLanguage(lang) {
      this.currentLang = lang;
    },

    openModal(tool) {
      this.activeModal = tool;
    },

    closeModal() {
      this.activeModal = null;
    },

    async runTool(toolId) {
      const tool = this.tools.find(t => t.id === toolId);
      const inputVal = (this.inputs[toolId] || '').trim();

      if (!inputVal) {
        alert('Please enter an input value to run this tool.');
        return;
      }

      const res = this.results[toolId];
      res.state = 'running';
      res.findings = [];
      res.raw = `[*] Starting ${tool.name} for input: ${inputVal}...\n`;
      res.addedToReport = false;
      const startTime = Date.now();

      // Timer update
      const timerInterval = setInterval(() => {
        if (res.state === 'running') {
          res.duration = ((Date.now() - startTime) / 1000).toFixed(1);
        } else {
          clearInterval(timerInterval);
        }
      }, 100);

      try {
        // In Phase 1 UI shell, we simulate realistic structured results based on the tool
        // (In Phase 3/4, this connects to /api/run/{toolId} via SSE streaming)
        await new Promise(r => setTimeout(r, 1200));

        res.state = 'success';
        res.duration = ((Date.now() - startTime) / 1000).toFixed(1);

        if (toolId === 'ipwhois') {
          res.findings = [
            { label: 'Query IP', value: inputVal },
            { label: 'ASN', value: 'AS15169' },
            { label: 'ASN Description', value: 'GOOGLE - Google LLC, US' },
            { label: 'Registry', value: 'ARIN' },
            { label: 'Allocated Range', value: '8.8.8.0/24' },
            { label: 'Country', value: 'United States (US)' },
            { label: 'Abuse Email', value: 'abusecomplaints@google.com' }
          ];
          res.raw = JSON.stringify({
            query: inputVal,
            asn: "15169",
            asn_cidr: "8.8.8.0/24",
            asn_country_code: "US",
            asn_description: "GOOGLE - Google LLC, US",
            asn_registry: "arin",
            network: { name: "GOGL", type: "DIRECT ALLOCATION" }
          }, null, 2);
        } else if (toolId === 'whois') {
          res.findings = [
            { label: 'Domain', value: inputVal.toUpperCase() },
            { label: 'Registrar', value: 'MarkMonitor Inc.' },
            { label: 'Creation Date', value: '2007-10-09' },
            { label: 'Expiration Date', value: '2028-10-09' },
            { label: 'Status', value: 'clientTransferProhibited, active' },
            { label: 'DNSSEC', value: 'unsigned' }
          ];
          res.raw = `Domain Name: ${inputVal.toUpperCase()}\nRegistry Domain ID: 2336799_DOMAIN_COM-VRSN\nRegistrar: MarkMonitor Inc.\nUpdated Date: 2026-09-07\nCreation Date: 2007-10-09\nRegistry Expiry Date: 2028-10-09\nStatus: clientTransferProhibited`;
        } else if (toolId === 'dns') {
          res.findings = [
            { label: 'Host', value: inputVal },
            { label: 'A Records', value: '104.16.132.229, 104.16.133.229' },
            { label: 'MX Server', value: 'route1.mx.cloudflare.net (Priority 10)' },
            { label: 'Nameservers', value: 'ns3.cloudflare.com, ns4.cloudflare.com' }
          ];
          res.raw = `;; ANSWER SECTION:\n${inputVal}. 300 IN A 104.16.132.229\n${inputVal}. 300 IN A 104.16.133.229\n${inputVal}. 300 IN MX 10 route1.mx.cloudflare.net`;
        } else if (toolId === 'sherlock') {
          res.findings = [
            { label: 'GitHub', value: `https://github.com/${inputVal}` },
            { label: 'Reddit', value: `https://reddit.com/user/${inputVal}` },
            { label: 'Twitter / X', value: `https://x.com/${inputVal}` },
            { label: 'Keybase', value: `https://keybase.io/${inputVal}` }
          ];
          res.raw = `[*] Checking username ${inputVal} on:\n[+] GitHub: https://github.com/${inputVal}\n[+] Reddit: https://reddit.com/user/${inputVal}\n[+] Twitter: https://x.com/${inputVal}`;
        } else if (toolId === 'holehe') {
          res.findings = [
            { label: 'Google Account', value: 'Registered' },
            { label: 'Twitter / X', value: 'Registered' },
            { label: 'Instagram', value: 'Registered' },
            { label: 'Spotify', value: 'Not registered' }
          ];
          res.raw = `[+] google : ${inputVal} is used\n[+] twitter : ${inputVal} is used\n[+] instagram : ${inputVal} is used\n[-] spotify : not used`;
        } else if (toolId === 'phoneinfoga') {
          res.findings = [
            { label: 'Formatted E.164', value: inputVal },
            { label: 'Country', value: 'United States' },
            { label: 'Carrier', value: 'Verizon Wireless' },
            { label: 'Line Type', value: 'Mobile' }
          ];
          res.raw = `Country: United States\nLocation: California\nCarrier: Verizon Wireless\nLine type: Mobile\nValid: True`;
        } else {
          res.findings = [
            { label: 'Target', value: inputVal },
            { label: 'Status', value: 'Completed' },
            { label: 'Source', value: 'Passive Public Intel' }
          ];
          res.raw = `Completed scan for ${inputVal}.\nFound 3 passive intelligence records.`;
        }
      } catch (err) {
        res.state = 'error';
        res.findings = [];
        res.raw += `\n[!] Error running tool: ${err.message}`;
      }
    },

    addToReport(toolId) {
      const tool = this.tools.find(t => t.id === toolId);
      const res = this.results[toolId];
      if (!res || res.state !== 'success') return;

      const reportItem = {
        toolId: tool.id,
        toolName: tool.name,
        input: this.inputs[toolId],
        findings: [...res.findings],
        timestamp: new Date().toLocaleTimeString()
      };

      this.reportItems.push(reportItem);
      res.addedToReport = true;
    },

    removeReportItem(index) {
      this.reportItems.splice(index, 1);
    },

    clearReport() {
      this.reportItems = [];
      Object.keys(this.results).forEach(k => {
        this.results[k].addedToReport = false;
      });
    },

    clearResult(toolId) {
      this.results[toolId] = {
        state: 'idle',
        duration: 0,
        findings: [],
        raw: '',
        showRaw: false,
        addedToReport: false
      };
    },

    copyResult(toolId) {
      const res = this.results[toolId];
      if (!res) return;
      const text = res.showRaw 
        ? res.raw 
        : res.findings.map(f => `${f.label}: ${f.value}`).join('\n');
      
      navigator.clipboard.writeText(text).then(() => {
        this.copyFeedback = toolId;
        setTimeout(() => {
          this.copyFeedback = null;
        }, 1500);
      });
    }
  }));
});
