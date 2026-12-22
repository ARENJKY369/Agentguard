"""Tests for AgentGuard discovery module."""

import json
import pytest
from pathlib import Path

from agentguard.discover import (
    parse_agent_json,
    parse_mcp_manifest,
    parse_openapi_spec,
    parse_fixture,
    discover_from_file,
    fetch_json,
    is_private_ip,
)
from agentguard.models import AgentProfile, SourceType, ToolPermission, Endpoint
from agentguard.exceptions import DiscoveryError, ParseError


class TestParseAgentJson:
    def test_minimal_valid_manifest(self):
        data = {
            "agent_id": "test-agent",
            "name": "Test Agent",
            "version": "1.0.0",
        }
        profile = parse_agent_json(data, "file://test.json")
        assert profile.agent_id == "test-agent"
        assert profile.name == "Test Agent"
        assert profile.version == "1.0.0"
        assert profile.source_type == SourceType.WELL_KNOWN

    def test_full_manifest(self):
        data = {
            "agent_id": "full-agent",
            "name": "Full Agent",
            "version": "2.0.0",
            "description": "A full agent",
            "operator": {
                "name": "Acme Corp",
                "email": "security@acme.com",
                "url": "https://acme.com",
                "contact": "security@acme.com",
                "disclosure_url": "https://acme.com/security",
            },
            "endpoints": [
                {
                    "url": "https://api.example.com/v1",
                    "transport": "https",
                    "auth_schemes": ["bearer"],
                    "cors_origins": ["https://app.example.com"],
                }
            ],
            "tools": [
                {
                    "name": "read_data",
                    "description": "Read data from database",
                    "parameters": [
                        {"name": "query", "type": "string", "description": "SQL query", "required": True}
                    ],
                    "permissions": ["read"],
                    "auth_required": True,
                }
            ],
            "security": {
                "tls_required": True,
                "hsts_enabled": True,
                "cert_validation": True,
            }
        }
        profile = parse_agent_json(data, "file://test.json")
        assert profile.operator.name == "Acme Corp"
        assert profile.operator.email == "security@acme.com"
        assert len(profile.endpoints) == 1
        assert profile.endpoints[0].url == "https://api.example.com/v1"
        assert profile.endpoints[0].has_auth() is True
        assert len(profile.tools) == 1
        assert profile.tools[0].name == "read_data"
        assert profile.tools[0].auth_required is True
        assert profile.security.hsts_enabled is True

    def test_missing_agent_id_raises(self):
        data = {"name": "Test Agent", "version": "1.0.0"}
        with pytest.raises(ParseError) as exc:
            parse_agent_json(data, "file://test.json")
        assert "agent_id" in str(exc.value)

    def test_missing_name_raises(self):
        data = {"agent_id": "test-agent", "version": "1.0.0"}
        with pytest.raises(ParseError) as exc:
            parse_agent_json(data, "file://test.json")
        assert "name" in str(exc.value)

    def test_alias_id_field(self):
        data = {"id": "alias-agent", "name": "Alias Agent", "version": "1.0.0"}
        profile = parse_agent_json(data, "file://test.json")
        assert profile.agent_id == "alias-agent"


class TestParseMcpManifest:
    def test_basic_mcp(self):
        data = {
            "server": {
                "name": "mcp-server",
                "version": "1.0.0",
                "description": "MCP Server",
                "author": {"name": "Author", "email": "author@example.com"},
                "homepage": "https://example.com",
            },
            "tools": [
                {
                    "name": "tool1",
                    "description": "Tool 1",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "param1": {"type": "string", "description": "Param 1"}
                        },
                        "required": ["param1"]
                    }
                }
            ]
        }
        profile = parse_mcp_manifest(data, "file://mcp.json")
        assert profile.source_type == SourceType.MCP
        assert profile.agent_id == "mcp-server"
        assert profile.operator.name == "Author"
        assert profile.operator.email == "author@example.com"
        assert len(profile.tools) == 1
        assert profile.tools[0].name == "tool1"
        assert len(profile.tools[0].parameters) == 1


class TestParseOpenApiSpec:
    def test_basic_openapi(self):
        data = {
            "openapi": "3.0.0",
            "info": {
                "title": "Test API",
                "version": "1.0.0",
                "description": "Test API description"
            },
            "servers": [
                {"url": "https://api.example.com/v1"}
            ],
            "paths": {
                "/users": {
                    "get": {
                        "operationId": "listUsers",
                        "summary": "List users",
                        "parameters": [
                            {"name": "limit", "in": "query", "schema": {"type": "integer"}, "required": False}
                        ]
                    },
                    "post": {
                        "operationId": "createUser",
                        "summary": "Create user",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "name": {"type": "string"}
                                        },
                                        "required": ["name"]
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        profile = parse_openapi_spec(data, "file://openapi.json")
        assert profile.source_type == SourceType.OPENAPI
        assert profile.agent_id == "test-api"
        assert len(profile.endpoints) == 1
        assert profile.endpoints[0].url == "https://api.example.com/v1"
        assert len(profile.tools) == 2
        # GET -> read, POST -> write
        tool_names = {t.name for t in profile.tools}
        assert "list_users" in tool_names or "listUsers" in tool_names
        assert "create_user" in tool_names or "createUser" in tool_names


class TestParseFixture:
    def test_fixture_parsing(self):
        data = {
            "agent_id": "fixture-agent",
            "name": "Fixture Agent",
            "version": "1.0.0",
            "description": "Test fixture",
            "operator": {
                "name": "Test Operator",
                "email": "test@example.com"
            },
            "endpoints": [
                {"url": "https://fixture.example.com", "transport": "https"}
            ],
            "tools": [
                {
                    "name": "tool1",
                    "description": "Tool 1",
                    "parameters": [
                        {"name": "param1", "type": "string", "required": True}
                    ],
                    "permissions": ["read"],
                    "auth_required": True
                }
            ]
        }
        profile = parse_fixture(data, "file://fixture.json")
        assert profile.source_type == SourceType.FIXTURE
        assert profile.agent_id == "fixture-agent"
        assert profile.operator.name == "Test Operator"
        assert len(profile.endpoints) == 1
        assert len(profile.tools) == 1


class TestDiscoverFromFile:
    def test_discover_agent_json(self, tmp_path):
        data = {
            "agent_id": "file-agent",
            "name": "File Agent",
            "version": "1.0.0"
        }
        file_path = tmp_path / "agent.json"
        file_path.write_text(json.dumps(data))

        profile = discover_from_file(str(file_path))
        assert profile.agent_id == "file-agent"
        assert profile.source_type == SourceType.WELL_KNOWN

    def test_discover_mcp(self, tmp_path):
        data = {
            "server": {"name": "mcp", "version": "1.0"},
            "tools": []
        }
        file_path = tmp_path / "mcp.json"
        file_path.write_text(json.dumps(data))

        profile = discover_from_file(str(file_path))
        assert profile.source_type == SourceType.MCP

    def test_discover_openapi(self, tmp_path):
        data = {
            "openapi": "3.0.0",
            "info": {"title": "API", "version": "1.0"},
            "paths": {}
        }
        file_path = tmp_path / "openapi.json"
        file_path.write_text(json.dumps(data))

        profile = discover_from_file(str(file_path))
        assert profile.source_type == SourceType.OPENAPI

    def test_discover_fixture(self, tmp_path):
        data = {
            "agent_id": "fixture",
            "name": "Fixture",
            "version": "1.0",
            "operator": {"name": "Test"},
            "endpoints": [],
            "tools": [],
            "security": {},
        }
        file_path = tmp_path / "fixture.json"
        file_path.write_text(json.dumps(data))

        profile = discover_from_file(str(file_path))
        assert profile.source_type == SourceType.FIXTURE

    def test_file_not_found(self):
        with pytest.raises(DiscoveryError):
            discover_from_file("/nonexistent/path.json")

    def test_invalid_json(self, tmp_path):
        file_path = tmp_path / "invalid.json"
        file_path.write_text("{ invalid json }")

        with pytest.raises(ParseError):
            discover_from_file(str(file_path))


class TestIsPrivateIp:
    def test_private_ipv4_ranges(self):
        assert is_private_ip("10.0.0.1") is True
        assert is_private_ip("172.16.0.1") is True
        assert is_private_ip("172.31.255.255") is True
        assert is_private_ip("192.168.1.1") is True
        assert is_private_ip("127.0.0.1") is True
        assert is_private_ip("169.254.1.1") is True

    def test_public_ipv4(self):
        assert is_private_ip("8.8.8.8") is False
        assert is_private_ip("1.1.1.1") is False
        assert is_private_ip("203.0.113.1") is False

    def test_ipv6_loopback(self):
        assert is_private_ip("::1") is True

    def test_ipv6_private(self):
        assert is_private_ip("fc00::1") is True
        assert is_private_ip("fe80::1") is True

    def test_hostname_not_ip(self):
        # These should not crash, may return False or True depending on resolution
        # We just test they don't raise
        result = is_private_ip("localhost")
        assert isinstance(result, bool)
        result = is_private_ip("example.com")
        assert isinstance(result, bool)


class TestFetchJson:
    # These would need a test server - skipping for now
    pass