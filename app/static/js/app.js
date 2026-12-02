/**
 * OSINT Toolkit — Alpine.js Dashboard Controller
 * Combined Auto-Detecting OSINT Engine + Isolated ExifTool Metadata Tab + Multilingual Reports
 */

document.addEventListener('alpine:init', () => {
  Alpine.data('osintApp', () => ({
    // Navigation & i18n
    activeTab: 'combined',
    currentLang: localStorage.getItem('osint_lang') || 'en',
    i18n: {},

    // Modals & Drawers
    activeModal: null,
    showHowToUse: false,
    showReportDrawer: false,
    copyFeedback: null,
    reportFormat: 'pdf',
    reportLang: localStorage.getItem('osint_lang') || 'en',
    isExporting: false,
    uploadingToolId: null,
    isFileProtocol: window.location.protocol === 'file:',

    // Report Basket
    reportItems: [],

    // Unified Combined Search State
    unifiedInput: '',
    unifiedDefaultCountry: 'IN',
    unifiedOverrideType: null,
    unifiedClassification: null,
    unifiedState: 'idle', // 'idle' | 'running' | 'success' | 'error'
    unifiedToolsStatus: [],
    unifiedRawLog: '',
    unifiedResult: null,
    unifiedError: null,
    unifiedDuration: '0.0',
    unifiedAddedToReport: false,
    showUnifiedRaw: false,
    _classifyTimer: null,

    quickExamples: [
      { label: 'target@example.com', value: 'target@example.com' },
      { label: '+919876543210', value: '+919876543210' },
      { label: 'github.com', value: 'github.com' },
      { label: '8.8.8.8', value: '8.8.8.8' },
      { label: 'torvalds', value: 'torvalds' }
    ],

    // ExifTool State (Files / Metadata Tab)
    inputs: {
      exiftool: 'uploads/sample_with_gps.jpg'
    },
    results: {},
    tools: [
      {
        id: 'exiftool',
        name: 'ExifTool',
        category: 'metadata',
        categories: ['metadata'],
        description: 'Passive image metadata & EXIF forensics: camera model, GPS coordinates, timestamps, and software.',
        placeholder: 'uploads/sample_with_gps.jpg or image URL',
        logo: '/static/logos/exiftool.svg',
        installed: true,
        repo: 'https://github.com/exiftool/exiftool',
        license: 'Artistic-1.0'
      }
    ],

    get isReportEmpty() {
      return this.reportItems.length === 0;
    },

    get exiftoolObj() {
      return this.tools.find(t => t.id === 'exiftool') || this.tools[0];
    },

    get hasUnifiedFindings() {
      if (!this.unifiedResult) return false;
      const s = this.unifiedResult.sections || {};
      const totalSections = (s.network?.length || 0)
        + (s.email_accounts?.length || 0)
        + (s.social_profiles?.length || 0)
        + (s.phone_intel?.length || 0);
      const totalPivots = (this.unifiedResult.pivots || []).reduce((acc, p) => acc + (p.items?.length || 0), 0);
      return (totalSections + totalPivots) > 0;
    },

    async init() {
      this.tools.forEach(t => {
        this.results[t.id] = {
          state: 'idle',
          duration: 0,
          findings: [],
          raw: '',
          showRaw: false,
          addedToReport: false
        };
      });

      document.documentElement.lang = this.currentLang;
      document.body.className = `lang-${this.currentLang}`;
      this.reportLang = this.currentLang;

      await this.loadI18n(this.currentLang);
    },

    async loadI18n(lang) {
      try {
        const resp = await fetch(`/static/i18n/${lang}.json`);
        if (resp.ok) {
          this.i18n = await resp.json();
          this.currentLang = lang;
          this.reportLang = lang;
          localStorage.setItem('osint_lang', lang);
          document.documentElement.lang = lang;
          document.body.className = `lang-${lang}`;
        }
      } catch (e) {
        console.error('Failed to load translations:', e);
      }
    },

    t(keyPath, defaultVal = '') {
      const _activeLang = this.currentLang;
      if (!this.i18n) return defaultVal;
      const keys = keyPath.split('.');
      let cur = this.i18n;
      for (const k of keys) {
        if (cur && cur[k] !== undefined) {
          cur = cur[k];
        } else {
          return defaultVal;
        }
      }
      return cur;
    },

    normalizeKey(str) {
      if (!str) return '';
      return str.toLowerCase()
        .replace(/[^a-z0-9]+/g, '_')
        .replace(/^_+|_+$/g, '');
    },

    formatLabel(label) {
      if (!label) return '';
      const key = this.normalizeKey(label);
      return this.t(`labels.${key}`, label);
    },

    formatTypeName(typeKey) {
      if (!typeKey) return '';
      return this.t(`unified.types.${typeKey}`, typeKey);
    },

    isUrl(val) {
      if (typeof val !== 'string') return false;
      return val.startsWith('http://') || val.startsWith('https://');
    },

    formatUrlDisplay(url) {
      if (!url) return '';
      try {
        const u = new URL(url);
        const path = u.pathname.replace(/^\/+|\/+$/g, '');
        return path ? `${u.hostname}/${path}` : u.hostname;
      } catch (e) {
        return url;
      }
    },

    isMultiValue(val) {
      if (typeof val !== 'string') return false;
      return val.includes(', ') && val.split(', ').length >= 3;
    },

    getChips(val) {
      if (typeof val !== 'string') return [];
      return val.split(', ').map(s => s.trim()).filter(Boolean);
    },

    getMultiCount(val) {
      return `${this.getChips(val).length}`;
    },

    isRegistered(val) {
      return typeof val === 'string' && val.startsWith('Registered');
    },

    formatStatus(status) {
      if (!status) return '';
      return this.t(`status.${status.toLowerCase()}`, status);
    },

    getToolName(tool) {
      return this.t(`tools.${tool.id}.name`, tool.name);
    },

    getToolDesc(tool) {
      return this.t(`tools.${tool.id}.desc`, tool.description);
    },

    getToolCategory(tool) {
      return this.t(`categories.${tool.category}`, tool.category);
    },

    getToolPlaceholder(tool) {
      return this.t(`tools.${tool.id}.placeholder`, tool.placeholder);
    },

    switchTab(tab) {
      this.activeTab = tab;
    },

    setLanguage(lang) {
      this.loadI18n(lang);
    },

    openModal(tool) {
      this.activeModal = tool;
    },

    closeModal() {
      this.activeModal = null;
    },

    // ============================================================
    // Unified Combined Search
    // ============================================================
    onUnifiedInputChange() {
      this.unifiedOverrideType = null;
      if (this._classifyTimer) clearTimeout(this._classifyTimer);
      const val = (this.unifiedInput || '').trim();
      if (!val) {
        this.unifiedClassification = null;
        return;
      }
      this._classifyTimer = setTimeout(() => {
        this.classifyUnifiedInput();
      }, 180);
    },

    useExample(val) {
      this.unifiedInput = val;
      this.unifiedOverrideType = null;
      this.classifyUnifiedInput();
    },

    async classifyUnifiedInput() {
      const val = (this.unifiedInput || '').trim();
      if (!val) {
        this.unifiedClassification = null;
        return null;
      }
      try {
        const params = new URLSearchParams({
          input: val,
          default_country: this.unifiedDefaultCountry || 'IN'
        });
        if (this.unifiedOverrideType) {
          params.set('override_type', this.unifiedOverrideType);
        }
        const resp = await fetch(`/api/unified/classify?${params.toString()}`);
        if (resp.ok) {
          this.unifiedClassification = await resp.json();
          return this.unifiedClassification;
        }
      } catch (e) {
        console.warn('Classification request failed:', e);
      }
      return null;
    },

    switchOverrideType(newType) {
      this.unifiedOverrideType = newType;
      this.classifyUnifiedInput();
    },

    async runUnifiedSearch() {
      const val = (this.unifiedInput || '').trim();
      if (!val) return;

      this.unifiedState = 'running';
      this.unifiedToolsStatus = [];
      this.unifiedRawLog = '';
      this.unifiedResult = null;
      this.unifiedError = null;
      this.unifiedAddedToReport = false;
      this.showUnifiedRaw = false;
      this.unifiedDuration = '0.0';

      const startTime = Date.now();
      const timerInterval = setInterval(() => {
        if (this.unifiedState === 'running') {
          this.unifiedDuration = ((Date.now() - startTime) / 1000).toFixed(1);
        } else {
          clearInterval(timerInterval);
        }
      }, 100);

      try {
        const params = new URLSearchParams({
          input: val,
          default_country: this.unifiedDefaultCountry || 'IN',
          strict: 'true'
        });
        if (this.unifiedOverrideType) {
          params.set('override_type', this.unifiedOverrideType);
        }

        const response = await fetch(`/api/unified/run?${params.toString()}`);
        if (!response.ok) {
          const errData = await response.json().catch(() => ({ detail: response.statusText }));
          throw new Error(errData.detail || 'Unified search failed');
        }

        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;

          buffer += decoder.decode(value, { stream: true });
          const chunks = buffer.split('\n\n');
          buffer = chunks.pop();

          for (const chunk of chunks) {
            if (!chunk.startsWith('data: ')) continue;
            try {
              const event = JSON.parse(chunk.substring(6));
              if (event.type === 'classified') {
                this.unifiedClassification = event.data;
              } else if (event.type === 'unified_error') {
                this.unifiedState = 'error';
                this.unifiedError = event.data;
              } else if (event.type === 'tool_start') {
                const d = event.data;
                const existing = this.unifiedToolsStatus.find(t => t.tool_id === d.tool_id && t.target === d.target);
                if (!existing) {
                  this.unifiedToolsStatus.push({
                    tool_id: d.tool_id,
                    tool_name: d.tool_name,
                    target: d.target,
                    stage: d.stage || 'direct',
                    status: 'running',
                    duration: null
                  });
                }
                this.unifiedRawLog += `[${d.tool_name}] Starting (${d.stage || 'direct'}) for '${d.target}'...\n`;
              } else if (event.type === 'tool_log') {
                const d = event.data;
                this.unifiedRawLog += `[${d.tool_id}] ${d.line}\n`;
              } else if (event.type === 'tool_error') {
                const d = event.data;
                this.unifiedRawLog += `[${d.tool_id} !] ${d.line}\n`;
              } else if (event.type === 'tool_complete') {
                const d = event.data;
                const pill = this.unifiedToolsStatus.find(t => t.tool_id === d.tool_id && t.target === d.input);
                if (pill) {
                  pill.status = d.status === 'error' ? 'error' : 'success';
                  pill.duration = ((d.duration_ms || 0) / 1000).toFixed(1);
                }
              } else if (event.type === 'unified_complete') {
                this.unifiedResult = event.data;
                this.unifiedState = 'success';
                this.unifiedDuration = ((event.data?.summary?.duration_ms || (Date.now() - startTime)) / 1000).toFixed(1);
              }
            } catch (e) {
              console.error('Unified SSE parse error:', e);
            }
          }
        }

        if (this.unifiedState === 'running') {
          this.unifiedState = this.unifiedResult ? 'success' : 'error';
          this.unifiedDuration = ((Date.now() - startTime) / 1000).toFixed(1);
        }
      } catch (err) {
        this.unifiedState = 'error';
        this.unifiedError = { error: err.message, hint: null };
        this.unifiedDuration = ((Date.now() - startTime) / 1000).toFixed(1);
      } finally {
        clearInterval(timerInterval);
      }
    },

    addUnifiedToReport() {
      if (!this.unifiedResult || !this.unifiedResult.tool_results) return;
      this.unifiedResult.tool_results.forEach(item => {
        this.reportItems.push({ ...item });
      });
      this.unifiedAddedToReport = true;
    },

    async downloadUnifiedReport(format = 'pdf') {
      if (!this.unifiedResult || !this.unifiedResult.tool_results) return;
      const target = this.unifiedResult.summary?.normalized_input || this.unifiedInput;
      const title = this.currentLang === 'hi'
        ? `${target} - ओसिंट अन्वेषण रिपोर्ट`
        : (this.currentLang === 'mr' ? `${target} - ओसिंट तपासणी अहवाल` : `${target} - OSINT Investigation Report`);

      const payload = {
        title,
        language: this.currentLang,
        target_summary: target,
        results: this.unifiedResult.tool_results
      };
      await this.executeExport(payload, format, `osint_combined_${this.currentLang}_${Date.now()}.${format}`);
    },

    copyUnifiedResult() {
      if (!this.unifiedResult) return;
      let text = '';
      if (this.showUnifiedRaw) {
        text = this.unifiedRawLog;
      } else {
        const lines = [];
        const s = this.unifiedResult.sections || {};
        Object.values(s).forEach(items => {
          (items || []).forEach(it => {
            lines.push(`${it.label} [${(it.sources || []).join(' + ')}]: ${it.value}`);
          });
        });
        (this.unifiedResult.pivots || []).forEach(pg => {
          lines.push(`\n--- ${pg.title} ---`);
          (pg.items || []).forEach(it => {
            lines.push(`${it.label} [${(it.sources || []).join(' + ')}]: ${it.value}`);
          });
        });
        text = lines.join('\n');
      }

      navigator.clipboard.writeText(text).then(() => {
        this.copyFeedback = 'unified';
        setTimeout(() => { this.copyFeedback = null; }, 1500);
      });
    },

    clearUnifiedResult() {
      this.unifiedState = 'idle';
      this.unifiedToolsStatus = [];
      this.unifiedRawLog = '';
      this.unifiedResult = null;
      this.unifiedError = null;
      this.unifiedAddedToReport = false;
      this.showUnifiedRaw = false;
    },

    // ============================================================
    // Files / Metadata (ExifTool)
    // ============================================================
    async uploadImage(event, toolId) {
      const file = event.target.files?.[0];
      if (!file) return;

      this.uploadingToolId = toolId;
      const formData = new FormData();
      formData.append('file', file);

      try {
        const resp = await fetch('/api/upload', {
          method: 'POST',
          body: formData
        });

        if (!resp.ok) {
          const err = await resp.json().catch(() => ({ detail: 'Upload failed' }));
          throw new Error(err.detail || 'Upload failed');
        }

        const data = await resp.json();
        this.inputs[toolId] = data.filepath;
        await this.runTool(toolId);
      } catch (err) {
        alert(`File upload failed: ${err.message}`);
      } finally {
        this.uploadingToolId = null;
        event.target.value = '';
      }
    },

    async runTool(toolId) {
      const tool = this.tools.find(t => t.id === toolId);
      if (!tool) return;

      const inputVal = (this.inputs[toolId] || '').trim();
      if (!inputVal) {
        alert('Please enter a file path or image URL.');
        return;
      }

      const res = this.results[toolId];
      res.state = 'running';
      res.findings = [];
      res.raw = `[*] Initializing ${tool.name} for target '${inputVal}'...\n`;
      res.addedToReport = false;
      const startTime = Date.now();

      const timerInterval = setInterval(() => {
        if (res.state === 'running') {
          res.duration = ((Date.now() - startTime) / 1000).toFixed(1);
        } else {
          clearInterval(timerInterval);
        }
      }, 100);

      try {
        const url = `/api/run/${toolId}?input=${encodeURIComponent(inputVal)}`;
        const response = await fetch(url);

        if (!response.ok) {
          const errData = await response.json().catch(() => ({ detail: response.statusText }));
          throw new Error(errData.detail || 'Execution failed');
        }

        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;

          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split('\n\n');
          buffer = lines.pop();

          for (const line of lines) {
            if (line.startsWith('data: ')) {
              try {
                const event = JSON.parse(line.substring(6));
                if (event.type === 'log') {
                  res.raw += `${event.data}\n`;
                } else if (event.type === 'error') {
                  res.raw += `[!] ${event.data}\n`;
                } else if (event.type === 'complete') {
                  res.state = event.data.status || 'success';
                  res.findings = event.data.findings || [];
                  if (event.data.raw) {
                    res.raw = event.data.raw;
                  }
                }
              } catch (e) {
                console.error('SSE JSON parse error:', e);
              }
            }
          }
        }

        res.duration = ((Date.now() - startTime) / 1000).toFixed(1);
        if (res.state === 'running') {
          res.state = 'success';
        }
      } catch (err) {
        res.state = 'error';
        res.duration = ((Date.now() - startTime) / 1000).toFixed(1);
        res.raw += `\n[!] Execution error: ${err.message}\n`;
        res.findings = [{ label: 'Error', value: err.message, confidence: 'high' }];
      } finally {
        clearInterval(timerInterval);
      }
    },

    addToReport(toolId) {
      const tool = this.tools.find(t => t.id === toolId);
      const res = this.results[toolId];
      if (!res || res.state !== 'success') return;

      this.reportItems.push({
        tool_id: tool.id,
        tool_name: tool.name,
        input: this.inputs[toolId],
        status: res.state,
        started_at: new Date().toISOString(),
        duration_ms: Math.round(parseFloat(res.duration || '1') * 1000),
        findings: [...res.findings],
        raw: res.raw,
        errors: []
      });
      res.addedToReport = true;
    },

    addAllCompletedToReport() {
      if (this.unifiedState === 'success' && !this.unifiedAddedToReport) {
        this.addUnifiedToReport();
      }
      this.tools.forEach(tool => {
        const res = this.results[tool.id];
        if (res && res.state === 'success' && !res.addedToReport) {
          this.addToReport(tool.id);
        }
      });
    },

    removeReportItem(index) {
      const item = this.reportItems[index];
      if (item && this.results[item.tool_id]) {
        this.results[item.tool_id].addedToReport = false;
      }
      if (item && item.tool_id === 'combined_verified') {
        this.unifiedAddedToReport = false;
      }
      this.reportItems.splice(index, 1);
    },

    clearReport() {
      this.reportItems = [];
      this.unifiedAddedToReport = false;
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
        setTimeout(() => { this.copyFeedback = null; }, 1500);
      });
    },

    async downloadToolReport(toolId, format = 'pdf') {
      const tool = this.tools.find(t => t.id === toolId);
      const res = this.results[toolId];
      if (!res || res.state !== 'success') return;

      const toolItem = {
        tool_id: tool.id,
        tool_name: tool.name,
        input: this.inputs[toolId] || '',
        status: res.state,
        started_at: new Date().toISOString(),
        duration_ms: Math.round(parseFloat(res.duration || '1') * 1000),
        findings: [...res.findings],
        raw: res.raw,
        errors: []
      };

      const title = this.currentLang === 'hi'
        ? `${tool.name} - ओसिंट अन्वेषण रिपोर्ट`
        : (this.currentLang === 'mr' ? `${tool.name} - ओसिंट तपासणी अहवाल` : `${tool.name} - OSINT Investigation Report`);

      const payload = {
        title,
        language: this.currentLang,
        target_summary: toolItem.input,
        results: [toolItem]
      };

      await this.executeExport(payload, format, `${tool.id}_report_${this.currentLang}_${Date.now()}.${format}`);
    },

    async exportReport(format = null) {
      if (this.isReportEmpty) return;
      const fmt = format || this.reportFormat || 'pdf';

      const payload = {
        title: this.reportLang === 'hi'
          ? 'ओसिंट अन्वेषण रिपोर्ट'
          : (this.reportLang === 'mr' ? 'ओसिंट तपासणी अहवाल' : 'OSINT Investigation Report'),
        language: this.reportLang,
        target_summary: this.reportItems[0]?.input || 'Investigation',
        results: this.reportItems
      };

      await this.executeExport(payload, fmt, `osint_report_${this.reportLang}_${Date.now()}.${fmt}`);
    },

    async executeExport(payload, format, filename) {
      this.isExporting = true;
      const endpoint = format === 'docx' ? '/api/report/docx' : '/api/report/pdf';

      try {
        const resp = await fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });

        if (!resp.ok) {
          const err = await resp.json().catch(() => ({ detail: 'Export failed' }));
          throw new Error(err.detail || 'Export failed');
        }

        const blob = await resp.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.style.display = 'none';
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        a.remove();
      } catch (e) {
        alert(`Export failed: ${e.message}`);
      } finally {
        this.isExporting = false;
      }
    }
  }));
});
