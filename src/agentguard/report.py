"""Editorial HTML Report Generator for AgentGuard.

Generates a self-contained, XSS-safe, high-contrast editorial security report
with embedded CSS/vanilla JS — strictly no external CDN/fonts.
"""

from __future__ import annotations

import html
import json
from dataclasses import asdict
from datetime import datetime
from typing import Any, Dict, List, Optional

from .models import Finding, Severity
from .auditor import AuditResult


# =============================================================================
# HTML Template (Self-contained, no external dependencies)
# =============================================================================

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="AgentGuard Security Audit Report">
    <title>{title}</title>
    <style>
{css}
    </style>
</head>
<body class="theme-{default_theme}">
    <div class="container">
        <header class="report-header">
            <div class="header-content">
                <h1>AgentGuard Security Audit Report</h1>
                <div class="header-meta">
                    <span class="badge badge-target">{target}</span>
                    <span class="badge badge-time">{timestamp}</span>
                    <span class="badge badge-version">AgentGuard v{version}</span>
                </div>
            </div>
            <div class="header-controls">
                <div class="theme-toggle" id="themeToggle" role="button" tabindex="0" aria-label="Toggle dark/light mode">
                    <svg class="icon-sun" viewBox="0 0 24 24" width="20" height="20"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>
                    <svg class="icon-moon" viewBox="0 0 24 24" width="20" height="20"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>
                </div>
            </div>
        </header>

        <main class="report-main">
            <section class="summary-section">
                <h2>Executive Summary</h2>
                <div class="summary-grid">
                    <div class="summary-card critical">
                        <span class="summary-count">{critical_count}</span>
                        <span class="summary-label">Critical</span>
                    </div>
                    <div class="summary-card high">
                        <span class="summary-count">{high_count}</span>
                        <span class="summary-label">High</span>
                    </div>
                    <div class="summary-card medium">
                        <span class="summary-count">{medium_count}</span>
                        <span class="summary-label">Medium</span>
                    </div>
                    <div class="summary-card low">
                        <span class="summary-count">{low_count}</span>
                        <span class="summary-label">Low</span>
                    </div>
                    <div class="summary-card info">
                        <span class="summary-count">{info_count}</span>
                        <span class="summary-label">Info</span>
                    </div>
                    <div class="summary-card total">
                        <span class="summary-count">{total_count}</span>
                        <span class="summary-label">Total Findings</span>
                    </div>
                </div>
                <div class="summary-details">
                    <dl>
                        <dt>Agent</dt><dd>{agent_name} ({agent_id})</dd>
                        <dt>Version</dt><dd>{agent_version}</dd>
                        <dt>Source</dt><dd>{source_type}: {source_uri}</dd>
                        <dt>Rules Executed</dt><dd>{rules_run} (Passed: {rules_passed}, Failed: {rules_failed})</dd>
                        <dt>Highest Severity</dt><dd><span class="severity-badge {highest_severity}">{highest_severity}</span></dd>
                        <dt>Scan Date</dt><dd>{scan_date}</dd>
                    </dl>
                </div>
            </section>

            <section class="filters-section">
                <h2>Findings</h2>
                <div class="filter-bar">
                    <div class="filter-group">
                        <label for="severityFilter">Severity:</label>
                        <select id="severityFilter" aria-label="Filter by severity">
                            <option value="all">All</option>
                            <option value="critical">Critical</option>
                            <option value="high">High</option>
                            <option value="medium">Medium</option>
                            <option value="low">Low</option>
                            <option value="info">Info</option>
                        </select>
                    </div>
                    <div class="filter-group">
                        <label for="searchFilter">Search:</label>
                        <input type="text" id="searchFilter" placeholder="Filter findings..." aria-label="Search findings">
                    </div>
                    <div class="filter-group">
                        <button id="expandAll" class="btn btn-secondary" aria-label="Expand all findings">Expand All</button>
                        <button id="collapseAll" class="btn btn-secondary" aria-label="Collapse all findings">Collapse All</button>
                    </div>
                </div>
                <p class="filter-result" id="filterResult">Showing <span id="visibleCount">{total_count}</span> of {total_count} findings</p>
            </section>

            <section class="findings-section">
                <ol class="findings-list" id="findingsList">
{findings_html}
                </ol>
            </section>
        </main>

        <footer class="report-footer">
            <p>Generated by <a href="https://github.com/agentguard/agentguard" target="_blank" rel="noopener">AgentGuard</a> v{version} on {timestamp}</p>
            <p class="disclaimer">This report is for informational purposes only. Verify findings independently before taking action.</p>
        </footer>
    </div>

    <script>
{js}
    </script>
</body>
</html>"""


# =============================================================================
# CSS Styles (Embedded, no external dependencies)
# =============================================================================

CSS_STYLES = """
/* ============================================================================
   CSS Custom Properties (Theming)
   ============================================================================ */
:root {
    /* Light theme (default) */
    --bg-primary: #ffffff;
    --bg-secondary: #f8f9fa;
    --bg-tertiary: #e9ecef;
    --text-primary: #212529;
    --text-secondary: #495057;
    --text-muted: #6c757d;
    --border-color: #dee2e6;
    --shadow-sm: 0 1px 2px rgba(0,0,0,0.05);
    --shadow-md: 0 4px 6px rgba(0,0,0,0.07);
    --shadow-lg: 0 10px 15px rgba(0,0,0,0.1);
    --radius-sm: 4px;
    --radius-md: 8px;
    --radius-lg: 12px;
    --transition: 0.2s ease;

    /* Severity colors */
    --critical: #dc2626;
    --critical-bg: #fef2f2;
    --critical-border: #fecaca;
    --high: #ea580c;
    --high-bg: #fff7ed;
    --high-border: #fed7aa;
    --medium: #d97706;
    --medium-bg: #fffbeb;
    --medium-border: #fde68a;
    --low: #65a30d;
    --low-bg: #f7fee7;
    --low-border: #d9f99d;
    --info: #2563eb;
    --info-bg: #eff6ff;
    --info-border: #bfdbfe;

    /* Theme colors (light) */
    --theme-bg: var(--bg-primary);
    --theme-card: var(--bg-primary);
    --theme-text: var(--text-primary);
    --theme-muted: var(--text-muted);
}

/* Dark theme */
.theme-dark {
    --bg-primary: #111827;
    --bg-secondary: #1f2937;
    --bg-tertiary: #374151;
    --text-primary: #f9fafb;
    --text-secondary: #e5e7eb;
    --text-muted: #9ca3af;
    --border-color: #374151;
    --shadow-sm: 0 1px 2px rgba(0,0,0,0.3);
    --shadow-md: 0 4px 6px rgba(0,0,0,0.4);
    --shadow-lg: 0 10px 15px rgba(0,0,0,0.5);

    --critical: #ef4444;
    --critical-bg: #450a0a;
    --critical-border: #7f1d1d;
    --high: #f97316;
    --high-bg: #431407;
    --high-border: #9a3412;
    --medium: #f59e0b;
    --medium-bg: #451a03;
    --medium-border: #854d0e;
    --low: #84cc16;
    --low-bg: #14532e;
    --low-border: #3f6212;
    --info: #3b82f6;
    --info-bg: #1e3a5f;
    --info-border: #1e40af;

    --theme-bg: var(--bg-primary);
    --theme-card: var(--bg-secondary);
    --theme-text: var(--text-primary);
    --theme-muted: var(--text-muted);
}

/* ============================================================================
   Base Styles
   ============================================================================ */
*, *::before, *::after {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
}

html {
    font-size: 16px;
    scroll-behavior: smooth;
}

body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    background-color: var(--theme-bg);
    color: var(--theme-text);
    line-height: 1.6;
    transition: background-color var(--transition), color var(--transition);
    min-height: 100vh;
}

.container {
    max-width: 1000px;
    margin: 0 auto;
    padding: 24px 16px;
}

/* ============================================================================
   Header
   ============================================================================ */
.report-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    margin-bottom: 32px;
    padding-bottom: 24px;
    border-bottom: 1px solid var(--border-color);
    flex-wrap: wrap;
    gap: 16px;
}

.header-content h1 {
    font-size: 1.875rem;
    font-weight: 700;
    color: var(--theme-text);
    margin-bottom: 12px;
    letter-spacing: -0.02em;
}

.header-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
}

.badge {
    display: inline-flex;
    align-items: center;
    padding: 4px 10px;
    font-size: 0.75rem;
    font-weight: 600;
    border-radius: 9999px;
    background-color: var(--bg-tertiary);
    color: var(--text-secondary);
    border: 1px solid var(--border-color);
}

.header-controls {
    display: flex;
    align-items: center;
}

.theme-toggle {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 44px;
    height: 44px;
    border: none;
    border-radius: var(--radius-md);
    background-color: var(--bg-tertiary);
    color: var(--theme-text);
    cursor: pointer;
    transition: background-color var(--transition), transform var(--transition);
}

.theme-toggle:hover {
    background-color: var(--border-color);
    transform: scale(1.05);
}

.theme-toggle:focus-visible {
    outline: 2px solid var(--info);
    outline-offset: 2px;
}

.theme-toggle .icon-sun {
    display: none;
}

.theme-toggle .icon-moon {
    display: block;
}

.theme-dark .theme-toggle .icon-sun {
    display: block;
}

.theme-dark .theme-toggle .icon-moon {
    display: none;
}

/* ============================================================================
   Summary Section
   ============================================================================ */
.summary-section {
    margin-bottom: 32px;
}

.summary-section h2,
.filters-section h2,
.findings-section h2 {
    font-size: 1.25rem;
    font-weight: 600;
    color: var(--theme-text);
    margin-bottom: 16px;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--border-color);
}

.summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
    gap: 12px;
    margin-bottom: 24px;
}

.summary-card {
    background: var(--theme-card);
    border: 1px solid var(--border-color);
    border-radius: var(--radius-md);
    padding: 16px;
    text-align: center;
    transition: box-shadow var(--transition), transform var(--transition);
}

.summary-card:hover {
    box-shadow: var(--shadow-md);
    transform: translateY(-2px);
}

.summary-count {
    display: block;
    font-size: 2.5rem;
    font-weight: 700;
    line-height: 1.2;
    margin-bottom: 4px;
}

.summary-label {
    display: block;
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--theme-muted);
}

.summary-card.critical .summary-count { color: var(--critical); }
.summary-card.high .summary-count { color: var(--high); }
.summary-card.medium .summary-count { color: var(--medium); }
.summary-card.low .summary-count { color: var(--low); }
.summary-card.info .summary-count { color: var(--info); }
.summary-card.total .summary-count { color: var(--theme-text); }

.summary-details dl {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 12px 24px;
    background: var(--theme-card);
    border: 1px solid var(--border-color);
    border-radius: var(--radius-md);
    padding: 20px;
}

.summary-details dt {
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--theme-muted);
}

.summary-details dd {
    font-size: 0.875rem;
    color: var(--theme-text);
    word-break: break-word;
}

.severity-badge {
    display: inline-flex;
    align-items: center;
    padding: 2px 8px;
    font-size: 0.7rem;
    font-weight: 700;
    border-radius: 9999px;
    text-transform: uppercase;
}

.severity-badge.critical { background: var(--critical-bg); color: var(--critical); border: 1px solid var(--critical-border); }
.severity-badge.high { background: var(--high-bg); color: var(--high); border: 1px solid var(--high-border); }
.severity-badge.medium { background: var(--medium-bg); color: var(--medium); border: 1px solid var(--medium-border); }
.severity-badge.low { background: var(--low-bg); color: var(--low); border: 1px solid var(--low-border); }
.severity-badge.info { background: var(--info-bg); color: var(--info); border: 1px solid var(--info-border); }

/* ============================================================================
   Filters Section
   ============================================================================ */
.filters-section {
    margin-bottom: 24px;
}

.filter-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    align-items: center;
    margin-bottom: 12px;
}

.filter-group {
    display: flex;
    align-items: center;
    gap: 8px;
}

.filter-group label {
    font-size: 0.875rem;
    font-weight: 500;
    color: var(--theme-text);
    white-space: nowrap;
}

.filter-group select,
.filter-group input {
    padding: 8px 12px;
    font-size: 0.875rem;
    font-family: inherit;
    border: 1px solid var(--border-color);
    border-radius: var(--radius-sm);
    background: var(--theme-card);
    color: var(--theme-text);
    transition: border-color var(--transition), box-shadow var(--transition);
}

.filter-group select:focus,
.filter-group input:focus {
    outline: none;
    border-color: var(--info);
    box-shadow: 0 0 0 3px var(--info-bg);
}

.filter-group input {
    min-width: 200px;
}

.btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 8px 16px;
    font-size: 0.875rem;
    font-weight: 500;
    font-family: inherit;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    cursor: pointer;
    transition: all var(--transition);
}

.btn-secondary {
    background: var(--bg-tertiary);
    color: var(--theme-text);
    border-color: var(--border-color);
}

.btn-secondary:hover {
    background: var(--border-color);
}

.filter-result {
    font-size: 0.875rem;
    color: var(--theme-muted);
}

/* ============================================================================
   Findings List
   ============================================================================ */
.findings-list {
    list-style: none;
    counter-reset: finding-counter;
}

.finding-item {
    background: var(--theme-card);
    border: 1px solid var(--border-color);
    border-radius: var(--radius-md);
    margin-bottom: 12px;
    overflow: hidden;
    transition: box-shadow var(--transition);
}

.finding-item:hover {
    box-shadow: var(--shadow-md);
}

.finding-header {
    display: flex;
    align-items: flex-start;
    gap: 12px;
    padding: 16px 20px;
    background: var(--bg-secondary);
    border-bottom: 1px solid var(--border-color);
    cursor: pointer;
    user-select: none;
}

.finding-item.expanded .finding-header {
    border-bottom: none;
}

.finding-number {
    counter-increment: finding-counter;
    flex-shrink: 0;
    width: 28px;
    height: 28px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 0.75rem;
    font-weight: 700;
    color: var(--theme-muted);
    background: var(--bg-tertiary);
    border-radius: 50%;
}

.finding-main {
    flex: 1;
    min-width: 0;
}

.finding-title {
    font-size: 1rem;
    font-weight: 600;
    color: var(--theme-text);
    margin-bottom: 4px;
    line-height: 1.4;
}

.finding-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    font-size: 0.75rem;
    color: var(--theme-muted);
}

.finding-meta span {
    display: flex;
    align-items: center;
    gap: 4px;
}

.severity-tag {
    display: inline-flex;
    align-items: center;
    padding: 2px 8px;
    font-size: 0.65rem;
    font-weight: 700;
    border-radius: 9999px;
    text-transform: uppercase;
    letter-spacing: 0.02em;
}

.severity-tag.critical { background: var(--critical-bg); color: var(--critical); border: 1px solid var(--critical-border); }
.severity-tag.high { background: var(--high-bg); color: var(--high); border: 1px solid var(--high-border); }
.severity-tag.medium { background: var(--medium-bg); color: var(--medium); border: 1px solid var(--medium-border); }
.severity-tag.low { background: var(--low-bg); color: var(--low); border: 1px solid var(--low-border); }
.severity-tag.info { background: var(--info-bg); color: var(--info); border: 1px solid var(--info-border); }

.finding-toggle {
    flex-shrink: 0;
    width: 28px;
    height: 28px;
    display: flex;
    align-items: center;
    justify-content: center;
    border: none;
    background: transparent;
    color: var(--theme-muted);
    cursor: pointer;
    border-radius: var(--radius-sm);
    transition: background-color var(--transition), color var(--transition);
}

.finding-toggle:hover {
    background: var(--bg-tertiary);
    color: var(--theme-text);
}

.finding-toggle svg {
    width: 20px;
    height: 20px;
    transition: transform var(--transition);
}

.finding-item.expanded .finding-toggle svg {
    transform: rotate(180deg);
}

.finding-content {
    padding: 20px;
    display: none;
}

.finding-item.expanded .finding-content {
    display: block;
    animation: slideDown 0.2s ease;
}

@keyframes slideDown {
    from { opacity: 0; transform: translateY(-8px); }
    to { opacity: 1; transform: translateY(0); }
}

.finding-section {
    margin-bottom: 20px;
}

.finding-section:last-child {
    margin-bottom: 0;
}

.finding-section h4 {
    font-size: 0.875rem;
    font-weight: 600;
    color: var(--theme-text);
    margin-bottom: 8px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
}

.finding-section p {
    font-size: 0.875rem;
    line-height: 1.7;
    color: var(--theme-text);
    white-space: pre-wrap;
    word-break: break-word;
}

.finding-section code {
    font-family: "SF Mono", "Fira Code", "Fira Mono", Menlo, monospace;
    font-size: 0.8125rem;
    background: var(--bg-tertiary);
    padding: 2px 6px;
    border-radius: var(--radius-sm);
}

.finding-section pre {
    font-family: "SF Mono", "Fira Code", "Fira Mono", Menlo, monospace;
    font-size: 0.8125rem;
    background: var(--bg-tertiary);
    border: 1px solid var(--border-color);
    border-radius: var(--radius-md);
    padding: 16px;
    overflow-x: auto;
    margin-top: 8px;
    white-space: pre-wrap;
    word-break: break-word;
}

.remediation-box {
    background: var(--low-bg);
    border: 1px solid var(--low-border);
    border-radius: var(--radius-md);
    padding: 16px;
}

.remediation-box h4 {
    color: var(--low);
}

/* ============================================================================
   Footer
   ============================================================================ */
.report-footer {
    margin-top: 48px;
    padding-top: 24px;
    border-top: 1px solid var(--border-color);
    text-align: center;
    color: var(--theme-muted);
    font-size: 0.875rem;
}

.report-footer a {
    color: var(--info);
    text-decoration: none;
    transition: color var(--transition);
}

.report-footer a:hover {
    color: var(--high);
    text-decoration: underline;
}

.disclaimer {
    margin-top: 8px;
    font-size: 0.75rem;
    opacity: 0.8;
}

/* ============================================================================
   Hidden State
   ============================================================================ */
.hidden {
    display: none !important;
}

/* ============================================================================
   Print Styles
   ============================================================================ */
@media print {
    .theme-toggle,
    .filter-bar,
    .finding-toggle,
    .btn {
        display: none !important;
    }
    
    .finding-content {
        display: block !important;
    }
    
    .finding-item {
        break-inside: avoid;
        box-shadow: none;
        border: 1px solid #ccc;
    }
    
    body {
        background: white !important;
        color: black !important;
    }
    
    .theme-light,
    .theme-dark {
        background: white !important;
    }
}

/* ============================================================================
   Responsive
   ============================================================================ */
@media (max-width: 640px) {
    .container {
        padding: 16px 12px;
    }
    
    .report-header {
        flex-direction: column;
        align-items: stretch;
    }
    
    .header-controls {
        justify-content: flex-end;
    }
    
    .summary-grid {
        grid-template-columns: repeat(2, 1fr);
    }
    
    .filter-bar {
        flex-direction: column;
        align-items: stretch;
    }
    
    .filter-group {
        width: 100%;
    }
    
    .filter-group input {
        min-width: 0;
        flex: 1;
    }
    
    .summary-details dl {
        grid-template-columns: 1fr;
    }
}"""


# =============================================================================
# JavaScript (Embedded, vanilla JS)
# =============================================================================

JS_SCRIPT = """
// ============================================================================
// Theme Management
// ============================================================================
(function() {
    const themeToggle = document.getElementById('themeToggle');
    const html = document.documentElement;
    const THEME_KEY = 'agentguard-theme';
    
    // Load saved theme or default to system preference
    function initTheme() {
        const saved = localStorage.getItem(THEME_KEY);
        if (saved) {
            html.classList.toggle('theme-dark', saved === 'dark');
        } else {
            const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
            html.classList.toggle('theme-dark', prefersDark);
        }
    }
    
    function toggleTheme() {
        const isDark = html.classList.toggle('theme-dark');
        localStorage.setItem(THEME_KEY, isDark ? 'dark' : 'light');
    }
    
    themeToggle?.addEventListener('click', toggleTheme);
    themeToggle?.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            toggleTheme();
        }
    });
    
    initTheme();
})();

// ============================================================================
// Findings Filtering & Search
// ============================================================================
(function() {
    const severityFilter = document.getElementById('severityFilter');
    const searchFilter = document.getElementById('searchFilter');
    const expandAllBtn = document.getElementById('expandAll');
    const collapseAllBtn = document.getElementById('collapseAll');
    const findingsList = document.getElementById('findingsList');
    const visibleCountEl = document.getElementById('visibleCount');
    
    const findings = Array.from(findingsList?.querySelectorAll('.finding-item') || []);
    const totalCount = findings.length;
    
    function updateVisibility() {
        const severityValue = severityFilter?.value || 'all';
        const searchValue = (searchFilter?.value || '').toLowerCase().trim();
        
        let visibleCount = 0;
        
        findings.forEach(finding => {
            const severity = finding.dataset.severity || '';
            const text = finding.textContent.toLowerCase();
            
            const severityMatch = severityValue === 'all' || severity === severityValue;
            const searchMatch = !searchValue || text.includes(searchValue);
            
            const isVisible = severityMatch && searchMatch;
            finding.classList.toggle('hidden', !isVisible);
            
            if (isVisible) visibleCount++;
        });
        
        if (visibleCountEl) {
            visibleCountEl.textContent = visibleCount;
        }
    }
    
    severityFilter?.addEventListener('change', updateVisibility);
    searchFilter?.addEventListener('input', debounce(updateVisibility, 150));
    
    // Debounce utility
    function debounce(fn, delay) {
        let timeoutId;
        return (...args) => {
            clearTimeout(timeoutId);
            timeoutId = setTimeout(() => fn.apply(this, args), delay);
        }
    }
    
    // Expand/Collapse All
    expandAllBtn?.addEventListener('click', () => {
        findings.forEach(f => f.classList.add('expanded'));
    });
    
    collapseAllBtn?.addEventListener('click', () => {
        findings.forEach(f => f.classList.remove('expanded'));
    });
    
    // Toggle individual finding
    document.querySelectorAll('.finding-header').forEach(header => {
        header.addEventListener('click', (e) => {
            // Don't toggle if clicking on the toggle button itself
            if (e.target.closest('.finding-toggle')) return;
            
            const item = header.closest('.finding-item');
            if (item) item.classList.toggle('expanded');
        });
    });
    
    // Toggle button click
    document.querySelectorAll('.finding-toggle').forEach(btn => {
        btn.addEventListener('click', (e) => {
            e.stopPropagation();
            const item = btn.closest('.finding-item');
            if (item) item.classList.toggle('expanded');
        });
    });
    
    // Keyboard support for finding headers
    document.querySelectorAll('.finding-header').forEach(header => {
        header.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                header.click();
            }
        });
    });
})();

// ============================================================================
// Copy to Clipboard (for code blocks)
// ============================================================================
(function() {
    document.querySelectorAll('pre code').forEach(block => {
        const pre = block.parentElement;
        const btn = document.createElement('button');
        btn.className = 'copy-btn';
        btn.textContent = 'Copy';
        btn.setAttribute('aria-label', 'Copy code to clipboard');
        btn.style.cssText = `
            position: absolute;
            top: 8px;
            right: 8px;
            padding: 4px 8px;
            font-size: 0.7rem;
            background: var(--bg-tertiary);
            border: 1px solid var(--border-color);
            border-radius: 4px;
            cursor: pointer;
            opacity: 0;
            transition: opacity 0.2s;
        `;
        
        pre.style.position = 'relative';
        pre.appendChild(btn);
        
        pre.addEventListener('mouseenter', () => btn.style.opacity = '1');
        pre.addEventListener('mouseleave', () => btn.style.opacity = '0');
        
        btn.addEventListener('click', async () => {
            try {
                await navigator.clipboard.writeText(block.textContent);
                btn.textContent = 'Copied!';
                setTimeout(() => btn.textContent = 'Copy', 2000);
            } catch (err) {
                btn.textContent = 'Failed';
                setTimeout(() => btn.textContent = 'Copy', 2000);
            }
        });
    });
})();

// ============================================================================
// Smooth Scroll for Anchor Links
// ============================================================================
(function() {
    document.querySelectorAll('a[href^="#"]').forEach(anchor => {
        anchor.addEventListener('click', function(e) {
            const target = document.querySelector(this.getAttribute('href'));
            if (target) {
                e.preventDefault();
                target.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
        });
    });
})();
"""


def escape_html(text: str) -> str:
    """Escape HTML special characters."""
    return html.escape(text, quote=True)


def severity_to_class(severity: Severity) -> str:
    """Convert severity to CSS class."""
    return severity.value.lower()


def format_timestamp(dt: Optional[datetime] = None) -> str:
    """Format timestamp for display."""
    if dt is None:
        dt = datetime.utcnow()
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def generate_findings_html(findings: List[Finding]) -> str:
    """Generate HTML for all findings."""
    if not findings:
        return '                <li class="finding-item"><div class="finding-content"><p>No findings.</p></div></li>'
    
    html_parts = []
    for idx, finding in enumerate(findings, 1):
        severity_class = severity_to_class(finding.severity)
        escaped_message = escape_html(finding.message)
        escaped_remediation = escape_html(finding.remediation)
        escaped_evidence = escape_html(json.dumps(finding.evidence, indent=2))
        escaped_location = escape_html(finding.location)
        escaped_rule_id = escape_html(finding.rule_id)
        escaped_rule_name = escape_html(finding.rule_name)
        escaped_target = escape_html(finding.target)
        
        # Build sections
        sections_html = []
        
        # Location
        if finding.location:
            sections_html.append(f'''
            <div class="finding-section">
                <h4>Location</h4>
                <p><code>{escape_html(finding.location)}</code></p>
            </div>''')
        
        # Evidence
        if finding.evidence:
            sections_html.append(f'''
            <div class="finding-section">
                <h4>Evidence</h4>
                <pre>{escaped_evidence}</pre>
            </div>''')
        
        # Remediation
        if finding.remediation:
            sections_html.append(f'''
            <div class="finding-section remediation-box">
                <h4>Remediation</h4>
                <p>{escaped_remediation}</p>
            </div>''')
        
        # References
        if finding.references:
            refs_html = ''.join(f'<li><a href="{escape_html(ref)}" target="_blank" rel="noopener">{escape_html(ref)}</a></li>' for ref in finding.references)
            sections_html.append(f'''
            <div class="finding-section">
                <h4>References</h4>
                <ul>{refs_html}</ul>
            </div>''')
        
        finding_html = f'''
            <li class="finding-item" data-severity="{severity_class}">
                <div class="finding-header">
                    <span class="finding-number"></span>
                    <div class="finding-main">
                        <div class="finding-title">{escaped_message}</div>
                        <div class="finding-meta">
                            <span class="severity-tag {severity_class}">{escape_html(finding.severity.value.upper())}</span>
                            <span>Rule: <code>{escaped_rule_id}</code></span>
                            <span>{escape_html(finding.rule_name)}</span>
                        </div>
                    </div>
                    <button class="finding-toggle" aria-label="Toggle details" aria-expanded="false">
                        <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2">
                            <polyline points="6 9 12 15 18 9"></polyline>
                        </svg>
                    </button>
                </div>
                <div class="finding-content">
                    {''.join(sections_html)}
                </div>
            </li>'''
        html_parts.append(finding_html)
    
    return '\n'.join(html_parts)


def generate_html_report(
    result: AuditResult,
    title: Optional[str] = None,
    default_theme: str = "light"
) -> str:
    """Generate a self-contained editorial HTML security report.
    
    Args:
        result: AuditResult containing profile and findings
        title: Custom report title (defaults to agent name)
        default_theme: Default theme ('light' or 'dark')
    
    Returns:
        Complete HTML document as string
    """
    profile = result.profile
    findings = result.findings
    
    # Count findings by severity
    severity_counts = {s.value: 0 for s in Severity}
    for f in findings:
        severity_counts[f.severity.value] += 1
    
    total_count = len(findings)
    
    # Generate findings HTML
    findings_html = generate_findings_html(findings)
    
    # Prepare template variables
    template_vars = {
        'title': title or f"AgentGuard Security Audit: {profile.name} ({profile.agent_id})",
        'default_theme': default_theme,
        'target': profile.source_uri,
        'timestamp': format_timestamp(),
        'version': "0.1.0",
        'critical_count': severity_counts['critical'],
        'high_count': severity_counts['high'],
        'medium_count': severity_counts['medium'],
        'low_count': severity_counts['low'],
        'info_count': severity_counts['info'],
        'total_count': total_count,
        'agent_name': profile.name,
        'agent_id': profile.agent_id,
        'agent_version': profile.version,
        'source_type': profile.source_type.value,
        'source_uri': profile.source_uri,
        'rules_run': result.rules_run,
        'rules_passed': result.rules_passed,
        'rules_failed': result.rules_failed,
        'highest_severity': result.highest_severity.value.lower(),
        'scan_date': format_timestamp(profile.fetched_at),
        'findings_html': findings_html,
        'css': CSS_STYLES,
        'js': JS_SCRIPT,
    }
    
    return HTML_TEMPLATE.format(**template_vars)


def write_html_report(result: AuditResult, output_path: str, **kwargs) -> None:
    """Generate and write HTML report to file.
    
    Args:
        result: AuditResult to render
        output_path: Path to write HTML file
        **kwargs: Additional arguments passed to generate_html_report
    """
    html = generate_html_report(result, **kwargs)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)


if __name__ == "__main__":
    # Quick test
    from .models import AgentProfile, OperatorInfo, Endpoint, Tool, ToolParameter, SecurityMetadata, SourceType, ToolPermission, Finding, Severity
    from .auditor import AuditResult
    
    # Create a minimal test profile
    profile = AgentProfile(
        source_type=SourceType.FIXTURE,
        source_uri="test",
        agent_id="test-agent",
        name="Test Agent",
        version="1.0.0",
        operator=OperatorInfo(name="Test Corp", email="security@test.com"),
        endpoints=[Endpoint(url="https://api.example.com", transport="https")],
        tools=[Tool(name="test", description="Test tool", permissions=[ToolPermission.READ])],
    )
    
    findings = [
        Finding(rule_id="AG-001", rule_name="Test", severity=Severity.CRITICAL, message="Test finding"),
        Finding(rule_id="AG-002", rule_name="Test", severity=Severity.HIGH, message="Another finding"),
    ]
    
    result = AuditResult(profile=profile, findings=findings, rules_run=2, rules_passed=0, rules_failed=2)
    
    html = generate_html_report(result)
    print("HTML report generated successfully!")
    print(f"Length: {len(html)} characters")