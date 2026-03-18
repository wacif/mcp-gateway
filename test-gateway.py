#!/usr/bin/env python3
"""
Simple test script for the MCP OAuth 2.1 Gateway
Tests all major endpoints and flows.
"""

import json
import subprocess
import time
import sys
import os
import requests
from urllib.parse import urljoin

GATEWAY_URL = os.getenv("GATEWAY_URL", "http://localhost:3000")
ADMIN_KEY = os.getenv("GATEWAY_ADMIN_KEY", "admin-secret-change-me")

class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    RESET = '\033[0m'
    BOLD = '\033[1m'

def test(name, fn):
    """Run a test and print result"""
    try:
        fn()
        print(f"{Colors.GREEN}✓{Colors.RESET} {name}")
        return True
    except AssertionError as e:
        print(f"{Colors.RED}✗{Colors.RESET} {name}")
        print(f"  {Colors.RED}{e}{Colors.RESET}")
        return False
    except Exception as e:
        print(f"{Colors.RED}✗{Colors.RESET} {name}")
        print(f"  {Colors.RED}Error: {e}{Colors.RESET}")
        return False

def test_1_health():
    """Test health endpoint"""
    resp = requests.get(f"{GATEWAY_URL}/health")
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"
    data = resp.json()
    assert data["status"] == "ok", f"Status is {data['status']}, expected 'ok'"

def test_2_authorization_server_metadata():
    """Test RFC 8414 Authorization Server Metadata"""
    resp = requests.get(f"{GATEWAY_URL}/.well-known/oauth-authorization-server")
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"
    data = resp.json()
    assert "issuer" in data, "Missing issuer"
    assert "token_endpoint" in data, "Missing token_endpoint"
    assert "scopes_supported" in data, "Missing scopes_supported"

def test_3_protected_resource_metadata():
    """Test RFC 9728 Protected Resource Metadata"""
    resp = requests.get(f"{GATEWAY_URL}/.well-known/oauth-protected-resource")
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"
    data = resp.json()
    assert "resource" in data, "Missing resource"
    assert "scopes_supported" in data, "Missing scopes_supported"

# Store client_id and client_secret for next tests
test_client_id = None
test_client_secret = None
test_token = None

def test_4_register_client():
    """Test RFC 7591 Dynamic Client Registration"""
    global test_client_id, test_client_secret
    
    resp = requests.post(
        f"{GATEWAY_URL}/oauth/register",
        json={
            "client_name": "Test Client",
            "scope": "tools:get_weather tools:search_database"
        }
    )
    assert resp.status_code == 201, f"Expected 201, got {resp.status_code}"
    data = resp.json()
    assert "client_id" in data, "Missing client_id"
    assert "client_secret" in data, "Missing client_secret"
    
    test_client_id = data["client_id"]
    test_client_secret = data["client_secret"]
    
    print(f"  {Colors.BLUE}Registered: {test_client_id}{Colors.RESET}")

def test_5_token_endpoint():
    """Test OAuth 2.1 Token Endpoint"""
    global test_token
    
    resp = requests.post(
        f"{GATEWAY_URL}/oauth/token",
        json={
            "grant_type": "client_credentials",
            "client_id": test_client_id,
            "client_secret": test_client_secret,
            "scope": "tools:get_weather"
        }
    )
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"
    data = resp.json()
    assert "access_token" in data, "Missing access_token"
    assert data["token_type"] == "Bearer", f"Wrong token_type: {data['token_type']}"
    assert "tools:get_weather" in data["scope"], "Scope not in response"
    
    test_token = data["access_token"]
    print(f"  {Colors.BLUE}Token: {test_token[:20]}...{Colors.RESET}")

def test_6_mcp_without_token():
    """Test MCP endpoint requires Bearer token"""
    resp = requests.post(
        f"{GATEWAY_URL}/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize"
        }
    )
    assert resp.status_code == 401, f"Expected 401, got {resp.status_code}"
    assert "WWW-Authenticate" in resp.headers, "Missing WWW-Authenticate header"

def test_7_mcp_with_token():
    """Test MCP endpoint with Bearer token"""
    resp = requests.post(
        f"{GATEWAY_URL}/mcp",
        headers={
            "Authorization": f"Bearer {test_token}",
            "Content-Type": "application/json"
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize"
        }
    )
    # May fail if MCP server not running, but should parse the response
    assert resp.status_code in [200, 500], f"Unexpected status: {resp.status_code}"

def test_8_list_clients():
    """Test admin list clients endpoint"""
    resp = requests.get(
        f"{GATEWAY_URL}/oauth/clients",
        headers={"x-admin-key": ADMIN_KEY}
    )
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"
    data = resp.json()
    assert "clients" in data, "Missing clients array"
    assert len(data["clients"]) > 0, "No clients registered"

def test_9_update_scopes():
    """Test admin update client scopes endpoint"""
    resp = requests.patch(
        f"{GATEWAY_URL}/oauth/clients/{test_client_id}/scopes",
        headers={"x-admin-key": ADMIN_KEY},
        json={"scopes": ["tools:send_email"]}
    )
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"
    data = resp.json()
    assert data["scopes"] == ["tools:send_email"], f"Scopes not updated: {data['scopes']}"

def test_10_revoke_token():
    """Test token revocation"""
    resp = requests.post(
        f"{GATEWAY_URL}/oauth/revoke",
        json={"token": test_token}
    )
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"
    
    # Token should now be revoked
    resp2 = requests.post(
        f"{GATEWAY_URL}/mcp",
        headers={
            "Authorization": f"Bearer {test_token}",
            "Content-Type": "application/json"
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize"
        }
    )
    assert resp2.status_code == 401, f"Revoked token should return 401, got {resp2.status_code}"

def main():
    print(f"\n{Colors.BOLD}{Colors.BLUE}MCP OAuth 2.1 Gateway Test Suite{Colors.RESET}\n")
    
    # Check if gateway is running
    try:
        requests.get(f"{GATEWAY_URL}/health", timeout=2)
    except Exception as e:
        print(f"{Colors.RED}Gateway not running at {GATEWAY_URL}{Colors.RESET}")
        print(f"Start the gateway with: python3 mcp-gateway/gateway.py")
        sys.exit(1)
    
    tests = [
        ("Health check", test_1_health),
        ("Authorization Server Metadata (RFC 8414)", test_2_authorization_server_metadata),
        ("Protected Resource Metadata (RFC 9728)", test_3_protected_resource_metadata),
        ("Dynamic Client Registration (RFC 7591)", test_4_register_client),
        ("OAuth 2.1 Token Endpoint", test_5_token_endpoint),
        ("MCP endpoint blocks without token", test_6_mcp_without_token),
        ("MCP endpoint accepts Bearer token", test_7_mcp_with_token),
        ("Admin list clients", test_8_list_clients),
        ("Admin update client scopes", test_9_update_scopes),
        ("Token revocation", test_10_revoke_token),
    ]
    
    passed = 0
    failed = 0
    
    for name, fn in tests:
        if test(name, fn):
            passed += 1
        else:
            failed += 1
    
    print(f"\n{Colors.BOLD}Results:{Colors.RESET}")
    print(f"  {Colors.GREEN}Passed: {passed}{Colors.RESET}")
    if failed > 0:
        print(f"  {Colors.RED}Failed: {failed}{Colors.RESET}")
    
    print()
    sys.exit(0 if failed == 0 else 1)

if __name__ == "__main__":
    main()
