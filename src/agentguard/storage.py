"""Scan History Storage for AgentGuard.

SQLite-based persistent storage for scan history with WAL mode,
parameterized queries, and tables for scans, findings, and targets.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import AgentProfile, Finding, Severity, SourceType
from .scanner import ScanResult
from .exceptions import AgentGuardError


class StorageError(AgentGuardError):
    """Raised when storage operations fail."""
    pass


# Database schema
SCHEMA = """
-- Targets table: stores unique scan targets
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_uri TEXT NOT NULL UNIQUE,
    target_type TEXT NOT NULL,  -- 'domain', 'url', 'file'
    first_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    scan_count INTEGER NOT NULL DEFAULT 0
);

-- Scans table: stores each scan execution
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    scan_timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    agent_id TEXT,
    agent_name TEXT,
    agent_version TEXT,
    source_type TEXT,
    source_uri TEXT,
    rules_run INTEGER NOT NULL DEFAULT 0,
    rules_passed INTEGER NOT NULL DEFAULT 0,
    rules_failed INTEGER NOT NULL DEFAULT 0,
    highest_severity TEXT,
    has_critical BOOLEAN NOT NULL DEFAULT 0,
    scan_duration_ms INTEGER,
    scan_results_json TEXT,  -- JSON array of ScanResult objects
    profile_json TEXT,       -- JSON of AgentProfile
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Findings table: stores individual findings from scans
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    evidence_json TEXT,
    remediation TEXT,
    references_json TEXT,
    target TEXT,
    location TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Indexes for common queries
CREATE INDEX IF NOT EXISTS idx_scans_target_id ON scans(target_id);
CREATE INDEX IF NOT EXISTS idx_scans_timestamp ON scans(scan_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_scans_agent_id ON scans(agent_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_rule_id ON findings(rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_targets_uri ON targets(target_uri);

-- Trigger to update target's last_seen and scan_count
CREATE TRIGGER IF NOT EXISTS update_target_on_scan
AFTER INSERT ON scans
BEGIN
    UPDATE targets 
    SET last_seen = CURRENT_TIMESTAMP, scan_count = scan_count + 1
    WHERE id = NEW.target_id;
END;
"""


class ScanHistoryStorage:
    """SQLite-based scan history storage with thread-safe operations."""
    
    def __init__(self, db_path: Optional[str] = None):
        """Initialize storage with database path.
        
        Args:
            db_path: Path to SQLite database file. Defaults to ~/.agentguard/history.db
        """
        if db_path is None:
            home = Path.home()
            db_dir = home / ".agentguard"
            db_dir.mkdir(parents=True, exist_ok=True)
            db_path = str(db_dir / "history.db")
        
        self.db_path = db_path
        self._local = threading.local()
        self._init_db()
    
    def _get_connection(self) -> sqlite3.Connection:
        """Get thread-local database connection."""
        if not hasattr(self._local, 'conn') or self._local.conn is None:
            conn = sqlite3.connect(self.db_path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            # Enable WAL mode for better concurrency
            conn.execute("PRAGMA journal_mode=WAL")
            # Enable foreign keys
            conn.execute("PRAGMA foreign_keys=ON")
            # Set busy timeout
            conn.execute("PRAGMA busy_timeout=5000")
            self._local.conn = conn
        return self._local.conn
    
    def _init_db(self) -> None:
        """Initialize database schema."""
        conn = self._get_connection()
        conn.executescript(SCHEMA)
        conn.commit()
    
    @contextmanager
    def transaction(self):
        """Context manager for database transactions."""
        conn = self._get_connection()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    
    def close(self) -> None:
        """Close database connection."""
        if hasattr(self._local, 'conn') and self._local.conn is not None:
            self._local.conn.close()
            self._local.conn = None
    
    def __enter__(self):
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
    
    # =========================================================================
    # Target operations
    # =========================================================================
    
    def get_or_create_target(self, target_uri: str, target_type: str) -> int:
        """Get existing target ID or create new target.
        
        Args:
            target_uri: The target URI (domain, URL, or file path)
            target_type: Type of target ('domain', 'url', 'file')
            
        Returns:
            Target ID
        """
        conn = self._get_connection()
        cursor = conn.execute(
            "SELECT id FROM targets WHERE target_uri = ? AND target_type = ?",
            (target_uri, target_type)
        )
        row = cursor.fetchone()
        if row:
            return row["id"]
        
        cursor = conn.execute(
            "INSERT INTO targets (target_uri, target_type) VALUES (?, ?)",
            (target_uri, target_type)
        )
        conn.commit()
        return cursor.lastrowid
    
    def get_target(self, target_id: int) -> Optional[Dict[str, Any]]:
        """Get target by ID."""
        conn = self._get_connection()
        cursor = conn.execute("SELECT * FROM targets WHERE id = ?", (target_id,))
        row = cursor.fetchone()
        return dict(row) if row else None
    
    def list_targets(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        """List all targets with pagination."""
        conn = self._get_connection()
        cursor = conn.execute(
            "SELECT * FROM targets ORDER BY last_seen DESC LIMIT ? OFFSET ?",
            (limit, offset)
        )
        return [dict(row) for row in cursor.fetchall()]
    
    # =========================================================================
    # Scan operations
    # =========================================================================
    
    def save_scan(
        self,
        target_uri: str,
        target_type: str,
        profile: AgentProfile,
        scan_results: List[ScanResult],
        rules_run: int,
        rules_passed: int,
        rules_failed: int,
        findings: List[Finding],
        scan_duration_ms: Optional[int] = None,
    ) -> int:
        """Save a complete scan with profile, results, and findings.
        
        Returns:
            Scan ID
        """
        # Determine highest severity
        severity_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        highest_severity = "info"
        has_critical = False
        for f in findings:
            if severity_order.get(f.severity.value, 0) > severity_order.get(highest_severity, 0):
                highest_severity = f.severity.value
            if f.severity == Severity.CRITICAL:
                has_critical = True
        
        with self.transaction() as conn:
            # Get or create target
            target_id = self.get_or_create_target(target_uri, target_type)
            
            # Insert scan
            cursor = conn.execute(
                """INSERT INTO scans (
                    target_id, agent_id, agent_name, agent_version,
                    source_type, source_uri, rules_run, rules_passed,
                    rules_failed, highest_severity, has_critical,
                    scan_duration_ms, scan_results_json, profile_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    target_id,
                    profile.agent_id,
                    profile.name,
                    profile.version,
                    profile.source_type.value,
                    profile.source_uri,
                    rules_run,
                    rules_passed,
                    rules_failed,
                    highest_severity,
                    has_critical,
                    scan_duration_ms,
                    json.dumps([s.to_dict() for s in scan_results]),
                    json.dumps(self._profile_to_dict(profile)),
                )
            )
            scan_id = cursor.lastrowid
            
            # Insert findings
            for finding in findings:
                conn.execute(
                    """INSERT INTO findings (
                        scan_id, rule_id, rule_name, severity, message,
                        evidence_json, remediation, references_json, target, location
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        scan_id,
                        finding.rule_id,
                        finding.rule_name,
                        finding.severity.value,
                        finding.message,
                        json.dumps(finding.evidence),
                        finding.remediation,
                        json.dumps(finding.references),
                        finding.target,
                        finding.location,
                    )
                )
            
            return scan_id
    
    def _profile_to_dict(self, profile: AgentProfile) -> Dict[str, Any]:
        """Convert AgentProfile to dictionary for JSON storage."""
        return {
            "agent_id": profile.agent_id,
            "name": profile.name,
            "version": profile.version,
            "description": profile.description,
            "source_type": profile.source_type.value,
            "source_uri": profile.source_uri,
            "operator": {
                "name": profile.operator.name,
                "email": profile.operator.email,
                "url": profile.operator.url,
                "contact": profile.operator.contact,
                "disclosure_url": profile.operator.disclosure_url,
            },
            "endpoints": [
                {
                    "url": ep.url,
                    "transport": ep.transport,
                    "auth_schemes": ep.auth_schemes,
                    "cors_origins": ep.cors_origins,
                    "headers": ep.headers,
                }
                for ep in profile.endpoints
            ],
            "tools": [
                {
                    "name": t.name,
                    "description": t.description,
                    "parameters": [
                        {
                            "name": p.name,
                            "type": p.type,
                            "description": p.description,
                            "required": p.required,
                            "enum": p.enum,
                            "format": p.format,
                        }
                        for p in t.parameters
                    ],
                    "permissions": [p.value for p in t.permissions],
                    "auth_required": t.auth_required,
                    "returns": t.returns,
                    "examples": t.examples,
                }
                for t in profile.tools
            ],
            "security": {
                "tls_required": profile.security.tls_required,
                "hsts_enabled": profile.security.hsts_enabled,
                "cert_validation": profile.security.cert_validation,
                "cors_policy": profile.security.cors_policy,
                "rate_limits": profile.security.rate_limits,
                "security_headers": profile.security.security_headers,
            },
            "content_hash": profile.content_hash,
        }
    
    def get_scan(self, scan_id: int) -> Optional[Dict[str, Any]]:
        """Get scan by ID with findings."""
        conn = self._get_connection()
        cursor = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
        scan_row = cursor.fetchone()
        if not scan_row:
            return None
        
        scan = dict(scan_row)
        
        # Get findings
        cursor = conn.execute(
            """SELECT * FROM findings WHERE scan_id = ? 
            ORDER BY 
                CASE severity 
                    WHEN 'critical' THEN 5
                    WHEN 'high' THEN 4
                    WHEN 'medium' THEN 3
                    WHEN 'low' THEN 2
                    WHEN 'info' THEN 1
                    ELSE 0
                END DESC""",
            (scan_id,)
        )
        scan["findings"] = [dict(row) for row in cursor.fetchall()]
        
        # Get target
        cursor = conn.execute("SELECT * FROM targets WHERE id = ?", (scan["target_id"],))
        target_row = cursor.fetchone()
        if target_row:
            scan["target"] = dict(target_row)
        
        return scan
    
    def list_scans(
        self,
        limit: int = 20,
        offset: int = 0,
        target_id: Optional[int] = None,
        min_severity: Optional[str] = None,
        agent_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List scans with filtering and pagination."""
        conn = self._get_connection()
        
        query = "SELECT s.*, t.target_uri FROM scans s JOIN targets t ON s.target_id = t.id"
        params = []
        conditions = []
        
        if target_id is not None:
            conditions.append("s.target_id = ?")
            params.append(target_id)
        
        if min_severity is not None:
            severity_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
            min_score = severity_order.get(min_severity, 0)
            # This is a simplified approach - in practice you'd use a CASE statement
            conditions.append("s.highest_severity IN ({})".format(
                ",".join("?" for _ in [k for k, v in severity_order.items() if v >= min_score])
            ))
            params.extend([k for k, v in severity_order.items() if v >= min_score])
        
        if agent_id is not None:
            conditions.append("s.agent_id = ?")
            params.append(agent_id)
        
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        
        query += " ORDER BY s.scan_timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        
        cursor = conn.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]
    
    def get_scan_stats(self) -> Dict[str, Any]:
        """Get overall scan statistics."""
        conn = self._get_connection()
        
        stats = {}
        
        # Total scans
        cursor = conn.execute("SELECT COUNT(*) as count FROM scans")
        stats["total_scans"] = cursor.fetchone()["count"]
        
        # Total targets
        cursor = conn.execute("SELECT COUNT(*) as count FROM targets")
        stats["total_targets"] = cursor.fetchone()["count"]
        
        # Scans by severity
        cursor = conn.execute(
            "SELECT highest_severity, COUNT(*) as count FROM scans GROUP BY highest_severity"
        )
        stats["scans_by_severity"] = {row["highest_severity"]: row["count"] for row in cursor.fetchall()}
        
        # Findings by severity
        cursor = conn.execute(
            "SELECT severity, COUNT(*) as count FROM findings GROUP BY severity"
        )
        stats["findings_by_severity"] = {row["severity"]: row["count"] for row in cursor.fetchall()}
        
        # Top rules triggered
        cursor = conn.execute(
            "SELECT rule_id, rule_name, COUNT(*) as count FROM findings GROUP BY rule_id, rule_name ORDER BY count DESC LIMIT 10"
        )
        stats["top_rules"] = [dict(row) for row in cursor.fetchall()]
        
        # Recent scans
        cursor = conn.execute(
            "SELECT s.scan_timestamp, t.target_uri, s.agent_name, s.highest_severity, s.rules_failed "
            "FROM scans s JOIN targets t ON s.target_id = t.id "
            "ORDER BY s.scan_timestamp DESC LIMIT 10"
        )
        stats["recent_scans"] = [dict(row) for row in cursor.fetchall()]
        
        return stats
    
    def delete_scan(self, scan_id: int) -> bool:
        """Delete a scan and its findings."""
        conn = self._get_connection()
        cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        conn.commit()
        return cursor.rowcount > 0
    
    def delete_target(self, target_id: int) -> bool:
        """Delete a target and all associated scans."""
        conn = self._get_connection()
        cursor = conn.execute("DELETE FROM targets WHERE id = ?", (target_id,))
        conn.commit()
        return cursor.rowcount > 0


# Global storage instance
_storage_instance: Optional[ScanHistoryStorage] = None


def get_storage(db_path: Optional[str] = None) -> ScanHistoryStorage:
    """Get or create global storage instance."""
    global _storage_instance
    if _storage_instance is None:
        _storage_instance = ScanHistoryStorage(db_path)
    return _storage_instance


def close_storage() -> None:
    """Close global storage instance."""
    global _storage_instance
    if _storage_instance is not None:
        _storage_instance.close()
        _storage_instance = None