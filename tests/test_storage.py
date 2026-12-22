"""Tests for AgentGuard storage module."""

import json
import tempfile
import pytest
from pathlib import Path

from agentguard.storage import (
    ScanHistoryStorage,
    get_storage,
    close_storage,
)
from agentguard.models import (
    AgentProfile,
    Endpoint,
    OperatorInfo,
    Tool,
    ToolParameter,
    SecurityMetadata,
    SourceType,
    ToolPermission,
    Finding,
    Severity,
)
from agentguard.scanner import ScanResult as ScannerScanResult


class TestScanHistoryStorage:
    @pytest.fixture
    def temp_db(self):
        """Create a temporary database for testing."""
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
            db_path = f.name
        yield db_path
        # Cleanup
        Path(db_path).unlink(missing_ok=True)
        Path(db_path + '-wal').unlink(missing_ok=True)
        Path(db_path + '-shm').unlink(missing_ok=True)

    @pytest.fixture
    def storage(self, temp_db):
        """Create a storage instance with temp database."""
        storage = ScanHistoryStorage(temp_db)
        yield storage
        storage.close()

    @pytest.fixture
    def sample_profile(self):
        """Create a sample agent profile for testing."""
        return AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="file://test.json",
            agent_id="test-agent",
            name="Test Agent",
            version="1.0.0",
            description="A test agent",
            operator=OperatorInfo(
                name="Acme Corp",
                email="security@acme.com",
                url="https://acme.com",
                contact="security@acme.com",
                disclosure_url="https://acme.com/security",
            ),
            endpoints=[
                Endpoint(
                    url="https://api.example.com/v1",
                    transport="https",
                    auth_schemes=["bearer"],
                    cors_origins=["https://app.example.com"],
                    headers={"strict-transport-security": "max-age=31536000"},
                )
            ],
            tools=[
                Tool(
                    name="read_data",
                    description="Read data from database",
                    parameters=[
                        ToolParameter(
                            name="query",
                            type="string",
                            description="SQL query",
                            required=True,
                        )
                    ],
                    permissions=[ToolPermission.READ],
                    auth_required=True,
                    returns="Query results",
                    examples=[{"query": "SELECT * FROM users"}],
                )
            ],
            security=SecurityMetadata(
                tls_required=True,
                hsts_enabled=True,
                cert_validation=True,
            ),
        )

    @pytest.fixture
    def sample_scan_results(self):
        """Create sample scan results."""
        return [
            ScannerScanResult(
                url="https://api.example.com/v1",
                success=True,
                status_code=200,
                headers={"content-type": "application/json", "strict-transport-security": "max-age=31536000"},
                body='{"status": "ok"}',
                tls_info={"subject": {"CN": "api.example.com"}, "issuer": {"CN": "Let's Encrypt"}},
                cors_headers={"access-control-allow-origin": "https://app.example.com"},
                security_headers={"HSTS": "max-age=31536000"},
                redirect_chain=[],
                final_url="https://api.example.com/v1",
            ),
            ScannerScanResult(
                url="https://api.example.com/v2",
                success=False,
                status_code=None,
                error="Connection timeout",
            ),
        ]

    @pytest.fixture
    def sample_findings(self):
        """Create sample findings."""
        return [
            Finding(
                rule_id="AG-001",
                rule_name="Missing TLS Enforcement",
                severity=Severity.CRITICAL,
                message="Endpoint uses insecure transport: HTTP",
                evidence={"endpoint_url": "http://example.com", "transport": "http"},
                remediation="Use HTTPS",
                references=["https://owasp.org/..."],
                target="test",
                location="endpoints[0]",
            ),
            Finding(
                rule_id="AG-002",
                rule_name="Missing Operator Identity",
                severity=Severity.HIGH,
                message="Operator name is missing",
                evidence={},
                remediation="Add operator.name",
                references=[],
                target="test",
                location="operator.name",
            ),
        ]

    def test_database_creation(self, temp_db):
        """Test that database and tables are created."""
        storage = ScanHistoryStorage(temp_db)
        storage.close()
        
        # Reopen and verify tables exist
        conn = sqlite3.connect(temp_db)
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {row[0] for row in cursor.fetchall()}
        conn.close()
        
        assert "targets" in tables
        assert "scans" in tables
        assert "findings" in tables

    def test_wal_mode_enabled(self, temp_db):
        """Test that WAL mode is enabled."""
        storage = ScanHistoryStorage(temp_db)
        conn = storage._get_connection()
        cursor = conn.execute("PRAGMA journal_mode")
        mode = cursor.fetchone()[0]
        storage.close()
        assert mode.upper() == "WAL"

    def test_get_or_create_target(self, storage):
        """Test target creation and retrieval."""
        target_id1 = storage.get_or_create_target("example.com", "domain")
        target_id2 = storage.get_or_create_target("example.com", "domain")
        target_id3 = storage.get_or_create_target("https://api.example.com", "url")
        
        assert target_id1 == target_id2  # Same target returns same ID
        assert target_id1 != target_id3  # Different target returns different ID
        
        target = storage.get_target(target_id1)
        assert target["target_uri"] == "example.com"
        assert target["target_type"] == "domain"
        assert target["scan_count"] == 0

    def test_save_scan(self, storage, sample_profile, sample_scan_results, sample_findings):
        """Test saving a complete scan."""
        scan_id = storage.save_scan(
            target_uri="example.com",
            target_type="domain",
            profile=sample_profile,
            scan_results=sample_scan_results,
            rules_run=21,
            rules_passed=19,
            rules_failed=2,
            findings=sample_findings,
            scan_duration_ms=1500,
        )
        
        assert scan_id > 0
        
        # Verify scan was saved
        scan = storage.get_scan(scan_id)
        assert scan is not None
        assert scan["agent_id"] == "test-agent"
        assert scan["agent_name"] == "Test Agent"
        assert scan["agent_version"] == "1.0.0"
        assert scan["rules_run"] == 21
        assert scan["rules_passed"] == 19
        assert scan["rules_failed"] == 2
        assert scan["highest_severity"] == "critical"
        assert scan["has_critical"] == 1
        assert scan["scan_duration_ms"] == 1500
        
        # Verify findings
        assert len(scan["findings"]) == 2
        assert scan["findings"][0]["rule_id"] == "AG-001"
        assert scan["findings"][1]["rule_id"] == "AG-002"
        
        # Verify target was created and updated
        target = storage.get_target(scan["target_id"])
        assert target["target_uri"] == "example.com"
        assert target["target_type"] == "domain"
        assert target["scan_count"] == 1

    def test_list_scans(self, storage, sample_profile, sample_scan_results, sample_findings):
        """Test listing scans with pagination."""
        # Save multiple scans
        for i in range(5):
            storage.save_scan(
                target_uri=f"target{i}.com",
                target_type="domain",
                profile=sample_profile,
                scan_results=sample_scan_results,
                rules_run=21,
                rules_passed=20,
                rules_failed=1,
                findings=sample_findings[:1],
            )
        
        scans = storage.list_scans(limit=3, offset=0)
        assert len(scans) == 3
        
        scans = storage.list_scans(limit=3, offset=3)
        assert len(scans) == 2

    def test_list_scans_with_filters(self, storage, sample_profile, sample_scan_results, sample_findings):
        """Test listing scans with filters."""
        storage.save_scan(
            target_uri="filter-test.com",
            target_type="domain",
            profile=sample_profile,
            scan_results=sample_scan_results,
            rules_run=21,
            rules_passed=19,
            rules_failed=2,
            findings=sample_findings,
        )
        
        # Filter by target_id
        target_id = storage.get_or_create_target("filter-test.com", "domain")
        scans = storage.list_scans(target_id=target_id)
        assert len(scans) == 1
        assert scans[0]["target_uri"] == "filter-test.com"
        
        # Filter by agent_id
        scans = storage.list_scans(agent_id="test-agent")
        assert len(scans) >= 1

    def test_delete_scan(self, storage, sample_profile, sample_scan_results, sample_findings):
        """Test deleting a scan."""
        scan_id = storage.save_scan(
            target_uri="delete-test.com",
            target_type="domain",
            profile=sample_profile,
            scan_results=sample_scan_results,
            rules_run=21,
            rules_passed=20,
            rules_failed=1,
            findings=sample_findings[:1],
        )
        
        assert storage.get_scan(scan_id) is not None
        assert storage.delete_scan(scan_id) is True
        assert storage.get_scan(scan_id) is None
        assert storage.delete_scan(scan_id) is False  # Already deleted

    def test_delete_target_cascades(self, storage, sample_profile, sample_scan_results, sample_findings):
        """Test that deleting target deletes associated scans."""
        storage.save_scan(
            target_uri="cascade-test.com",
            target_type="domain",
            profile=sample_profile,
            scan_results=sample_scan_results,
            rules_run=21,
            rules_passed=20,
            rules_failed=1,
            findings=sample_findings[:1],
        )
        
        target_id = storage.get_or_create_target("cascade-test.com", "domain")
        assert storage.delete_target(target_id) is True
        
        # Scans should be deleted due to CASCADE
        scans = storage.list_scans(target_id=target_id)
        assert len(scans) == 0

    def test_get_scan_stats(self, storage, sample_profile, sample_scan_results, sample_findings):
        """Test getting scan statistics."""
        # Save a few scans
        for i in range(3):
            storage.save_scan(
                target_uri=f"stats-test{i}.com",
                target_type="domain",
                profile=sample_profile,
                scan_results=sample_scan_results,
                rules_run=21,
                rules_passed=19,
                rules_failed=2,
                findings=sample_findings,
            )
        
        stats = storage.get_scan_stats()
        
        assert stats["total_scans"] >= 3
        assert stats["total_targets"] >= 3
        assert "critical" in stats["scans_by_severity"]
        assert "high" in stats["findings_by_severity"]
        assert len(stats["top_rules"]) > 0
        assert len(stats["recent_scans"]) > 0

    def test_context_manager(self, temp_db):
        """Test using storage as context manager."""
        with ScanHistoryStorage(temp_db) as storage:
            target_id = storage.get_or_create_target("ctx-test.com", "domain")
            assert target_id > 0
        # Connection should be closed after context exit

    def test_close_storage(self, temp_db):
        """Test explicit close."""
        storage = ScanHistoryStorage(temp_db)
        storage.close()
        # Should be able to reopen
        storage2 = ScanHistoryStorage(temp_db)
        storage2.close()

    def test_profile_serialization(self, storage, sample_profile):
        """Test that profile is correctly serialized to JSON."""
        scan_id = storage.save_scan(
            target_uri="serialization-test.com",
            target_type="domain",
            profile=sample_profile,
            scan_results=[],
            rules_run=0,
            rules_passed=0,
            rules_failed=0,
            findings=[],
        )
        
        scan = storage.get_scan(scan_id)
        profile_json = json.loads(scan["profile_json"])
        
        assert profile_json["agent_id"] == "test-agent"
        assert profile_json["name"] == "Test Agent"
        assert len(profile_json["endpoints"]) == 1
        assert len(profile_json["tools"]) == 1
        assert profile_json["operator"]["name"] == "Acme Corp"


class TestGlobalStorage:
    def test_get_storage_singleton(self):
        """Test that get_storage returns singleton."""
        close_storage()  # Reset global
        
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
            db_path = f.name
        
        try:
            storage1 = get_storage(db_path)
            storage2 = get_storage(db_path)
            assert storage1 is storage2
        finally:
            close_storage()
            Path(db_path).unlink(missing_ok=True)
            Path(db_path + '-wal').unlink(missing_ok=True)
            Path(db_path + '-shm').unlink(missing_ok=True)

    def test_close_storage(self):
        """Test closing global storage."""
        close_storage()  # Reset
        
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
            db_path = f.name
        
        try:
            storage = get_storage(db_path)
            assert storage is not None
            
            close_storage()
            # Should be able to get new instance after close
            storage2 = get_storage(db_path)
            assert storage2 is not storage
        finally:
            close_storage()
            Path(db_path).unlink(missing_ok=True)
            Path(db_path + '-wal').unlink(missing_ok=True)
            Path(db_path + '-shm').unlink(missing_ok=True)


import sqlite3