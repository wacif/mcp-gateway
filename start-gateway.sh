#!/bin/bash
# Start the MCP OAuth Gateway

set -e

# Check if Python is available
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 is not installed"
    exit 1
fi

# Get the directory where this script is located
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
GATEWAY_DIR="$SCRIPT_DIR/mcp-gateway"

# Load .env if present
if [ -f "$SCRIPT_DIR/.env" ]; then
    set -a
    source "$SCRIPT_DIR/.env"
    set +a
fi

# Create virtual environment if it doesn't exist
if [ ! -d "$SCRIPT_DIR/.venv" ]; then
    echo "🔨 Creating Python virtual environment..."
    python3 -m venv "$SCRIPT_DIR/.venv"
fi

# Activate virtual environment
source "$SCRIPT_DIR/.venv/bin/activate"

# Install/update dependencies
echo "📦 Installing dependencies..."
"$SCRIPT_DIR/.venv/bin/python" -m pip install -q --upgrade pip
"$SCRIPT_DIR/.venv/bin/python" -m pip install -q -r "$GATEWAY_DIR/requirements.txt"

# Run the gateway
export PORT="${PORT:-3000}"

echo "🚀 Starting MCP OAuth Gateway (Python)..."
echo "   Port: $PORT"
echo "   Protected Resource: ${MCP_RESOURCE_URL:-$BASE_URL/mcp}"
echo "   Upstream MCP URL: ${UPSTREAM_MCP_URL:-http://127.0.0.1:8000/mcp}"
echo "   Required Scope: ${MCP_REQUIRED_SCOPE:-mcp:tools}"
echo ""

python3 "$GATEWAY_DIR/gateway.py"
