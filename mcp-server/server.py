#!/usr/bin/env python3
import os
import random
import secrets
from datetime import datetime, timezone

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo-tools")


@mcp.tool(description="Get current weather data and a 3-day forecast for a location.")
def get_weather(location: str, units: str = "metric") -> dict:
    imperial = units == "imperial"
    temp = "72°F" if imperial else "22°C"
    feels = "69°F" if imperial else "20°C"
    hi, lo = ("75°F", "61°F") if imperial else ("24°C", "16°C")

    return {
        "location": location,
        "units": units,
        "current": {
            "temperature": temp,
            "feels_like": feels,
            "condition": "Partly Cloudy",
            "humidity": "63%",
            "wind": "14 km/h NW",
            "uv_index": 4,
        },
        "forecast": [
            {"day": "Tomorrow", "condition": "Sunny", "high": hi, "low": lo},
            {
                "day": "Day 3",
                "condition": "Partly Cloudy",
                "high": "71°F" if imperial else "21°C",
                "low": "59°F" if imperial else "15°C",
            },
            {
                "day": "Day 4",
                "condition": "Rainy",
                "high": "65°F" if imperial else "18°C",
                "low": "55°F" if imperial else "13°C",
            },
        ],
        "last_updated": datetime.now(timezone.utc).isoformat(),
        "source": "WeatherAPI (mock)",
    }


@mcp.tool(description="Search mock database records.")
def search_database(query: str, table: str = "users", limit: int = 5) -> dict:
    limit = min(max(limit, 1), 20)
    db = {
        "users": [
            {"id": "usr_8f3a2c", "name": "Alice Johnson", "email": "alice@example.com", "role": "admin"},
            {"id": "usr_2c91d4", "name": "Bob Martinez", "email": "bob@example.com", "role": "member"},
            {"id": "usr_5d47e9", "name": "Carol White", "email": "carol@example.com", "role": "viewer"},
        ],
        "orders": [
            {"id": "ord_4a92f1", "customer": "Alice Johnson", "amount": "$249.00", "status": "delivered"},
            {"id": "ord_7b33e8", "customer": "Bob Martinez", "amount": "$89.50", "status": "processing"},
        ],
        "products": [
            {"id": "prd_aa11", "name": "Pro Plan", "price": "$49/mo", "stock": "unlimited"},
            {"id": "prd_bb22", "name": "Widget Kit", "price": "$29.99", "stock": 142},
        ],
        "logs": [
            {"id": "log_001", "level": "INFO", "message": "User login successful"},
            {"id": "log_002", "level": "WARN", "message": "Rate limit approaching"},
        ],
    }
    results = db.get(table, [])[:limit]
    return {
        "query": query,
        "table": table,
        "results": results,
        "total_found": len(results),
        "took_ms": random.randint(5, 25),
    }


@mcp.tool(description="Send an email notification (mock).")
def send_email(to: str, subject: str, body: str, cc: str | None = None) -> dict:
    return {
        "status": "sent",
        "message_id": f"msg_{secrets.token_hex(4)}",
        "to": to,
        "cc": cc,
        "subject": subject,
        "char_count": len(body),
        "queued_at": datetime.now(timezone.utc).isoformat(),
        "provider": "SMTP (mock)",
    }


@mcp.tool(description="Fetch analytics metrics (mock).")
def fetch_analytics(metric: str, period: str = "last_7d", breakdown: str = "daily") -> dict:
    base = random.randint(8000, 13000)
    days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    return {
        "metric": metric,
        "period": period,
        "breakdown": breakdown,
        "summary": {
            "total": base + random.randint(0, 3000),
            "average_per_day": base // 7,
            "change_vs_previous": f"+{random.uniform(5, 22):.1f}%",
            "peak_day": "Friday",
        },
        "data_points": [
            {"label": day, "value": base // 7 + random.randint(-600, 600)}
            for day in days
        ],
        "last_updated": datetime.now(timezone.utc).isoformat(),
    }


@mcp.tool(description="Generate a report document (mock).")
def generate_report(type: str, title: str | None = None, format: str = "pdf", include_charts: bool = True) -> dict:
    return {
        "report_id": f"rpt_{secrets.token_hex(4)}",
        "type": type,
        "title": title or f"{type.capitalize()} Report",
        "format": format,
        "include_charts": include_charts,
        "status": "generated",
        "stats": {
            "pages": random.randint(3, 9),
            "word_count": random.randint(1500, 3500),
            "charts": random.randint(2, 6) if include_charts else 0,
        },
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def run_streamable_http() -> None:
    host = os.getenv("MCP_HOST", "0.0.0.0")
    port = int(os.getenv("MCP_PORT", "8001"))
    path = os.getenv("MCP_PATH", "/mcp")

    try:
        mcp.run(transport="streamable-http", host=host, port=port, path=path)
    except TypeError:
        try:
            mcp.run(transport="streamable-http", host=host, port=port)
        except TypeError:
            mcp.run(transport="streamable-http")


if __name__ == "__main__":
    transport = os.getenv("MCP_TRANSPORT", "streamable-http").strip().lower()
    if transport == "stdio":
        mcp.run(transport="stdio")
    else:
        run_streamable_http()
