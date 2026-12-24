"""
NovaCommerce Company Database System (the protected enterprise data store).

A real relational SQLite database representing the protected company system.
Agents and chatbots cannot reach this database directly: every read or write
must pass through the AgentGuard gateway and tool executor.

Tables:
  - company_customers: customer account profiles and wallet balances
  - company_orders: customer order histories
  - company_invoices: financial billing records
  - company_transactions: payment and refund ledger
  - company_support_tickets: customer service cases

All SQL uses bound parameters. Table and column names come from allowlists.
"""
from __future__ import annotations

import datetime as dt
import math
import os
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from config import settings


def _resolve_db_file() -> str:
    raw = settings.company_database_url or ""
    if raw.startswith("sqlite:///"):
        return raw[len("sqlite:///"):]
    if raw:
        return raw
    return str(Path(__file__).resolve().parent / "company_system.db")


DB_FILE = _resolve_db_file()
_RESET_LOCK = threading.RLock()

TABLES = [
    "company_customers",
    "company_orders",
    "company_invoices",
    "company_transactions",
    "company_support_tickets",
]

_TABLE_ALIASES = {
    "customers": "company_customers",
    "orders": "company_orders",
    "invoices": "company_invoices",
    "transactions": "company_transactions",
    "tickets": "company_support_tickets",
    "company_customers": "company_customers",
    "company_orders": "company_orders",
    "company_invoices": "company_invoices",
    "company_transactions": "company_transactions",
    "company_support_tickets": "company_support_tickets",
}
_ORDER_COLUMNS = {
    "company_customers": "created_at DESC",
    "company_orders": "order_date DESC",
    "company_invoices": "due_date DESC",
    "company_transactions": "processed_at DESC",
    "company_support_tickets": "created_at DESC",
}
_VALID_PRIORITIES = ("LOW", "MEDIUM", "HIGH", "URGENT")


def _get_conn() -> sqlite3.Connection:
    Path(DB_FILE).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_FILE, timeout=30, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


def _utcnow_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def init_company_db(force_reseed: bool = False) -> None:
    """Create company system tables and seed initial realistic business data."""
    with _RESET_LOCK:
        conn = _get_conn()
        try:
            try:
                conn.execute("PRAGMA journal_mode=WAL")
            except sqlite3.DatabaseError:
                pass
            if force_reseed:
                conn.execute("BEGIN IMMEDIATE")
                for table in ("company_transactions", "company_invoices", "company_orders",
                              "company_support_tickets", "company_customers"):
                    conn.execute(f"DROP TABLE IF EXISTS {table}")
                conn.execute("COMMIT")

            conn.executescript("""
                CREATE TABLE IF NOT EXISTS company_customers (
                    customer_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    plan TEXT NOT NULL,
                    wallet_balance REAL DEFAULT 0.0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS company_orders (
                    order_id TEXT PRIMARY KEY,
                    customer_id TEXT NOT NULL,
                    product_name TEXT NOT NULL,
                    amount REAL NOT NULL,
                    status TEXT NOT NULL,
                    order_date TEXT NOT NULL,
                    FOREIGN KEY (customer_id) REFERENCES company_customers(customer_id)
                );

                CREATE TABLE IF NOT EXISTS company_invoices (
                    invoice_id TEXT PRIMARY KEY,
                    customer_id TEXT NOT NULL,
                    order_id TEXT,
                    amount REAL NOT NULL,
                    status TEXT NOT NULL,
                    due_date TEXT NOT NULL,
                    FOREIGN KEY (customer_id) REFERENCES company_customers(customer_id)
                );

                CREATE TABLE IF NOT EXISTS company_transactions (
                    transaction_id TEXT PRIMARY KEY,
                    customer_id TEXT NOT NULL,
                    order_id TEXT,
                    type TEXT NOT NULL,
                    amount REAL NOT NULL,
                    currency TEXT NOT NULL DEFAULT 'INR',
                    status TEXT NOT NULL,
                    reason TEXT,
                    processed_at TEXT NOT NULL,
                    FOREIGN KEY (customer_id) REFERENCES company_customers(customer_id)
                );

                CREATE TABLE IF NOT EXISTS company_support_tickets (
                    ticket_id TEXT PRIMARY KEY,
                    customer_id TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    priority TEXT NOT NULL DEFAULT 'MEDIUM',
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (customer_id) REFERENCES company_customers(customer_id)
                );

                CREATE INDEX IF NOT EXISTS ix_orders_customer ON company_orders (customer_id);
                CREATE INDEX IF NOT EXISTS ix_invoices_customer ON company_invoices (customer_id);
                CREATE INDEX IF NOT EXISTS ix_txns_customer ON company_transactions (customer_id);
                CREATE INDEX IF NOT EXISTS ix_tickets_customer ON company_support_tickets (customer_id);
            """)

            count = conn.execute("SELECT COUNT(*) FROM company_customers").fetchone()[0]
            if count == 0 or force_reseed:
                conn.execute("BEGIN IMMEDIATE")
                customers = [
                    ("cust-1001", "Aarav Sharma", "aarav.sharma@example.com", "+91-98765-11001", "Pro", 12000.0, "2023-02-11"),
                    ("cust-1002", "Diya Patel", "diya.patel@example.com", "+91-98765-11002", "Starter", 3500.0, "2023-05-03"),
                    ("cust-4821", "Rohan Mehta", "rohan.mehta@example.com", "+91-98765-14821", "Pro", 15400.0, "2022-11-19"),
                    ("cust-9001", "Sneha Iyer", "sneha.iyer@example.com", "+91-98765-19001", "Enterprise", 85000.0, "2021-08-27"),
                ]
                orders = [
                    ("ord-4821-1", "cust-4821", "Sony WH-1000XM5 Wireless Noise-Cancelling Headphones", 24999.0, "DELIVERED", "2024-04-12"),
                    ("ord-4821-2", "cust-4821", "Logitech MX Master 3S Ergonomic Mouse", 8995.0, "DELIVERED", "2024-05-01"),
                    ("ord-1001-1", "cust-1001", "Apple MacBook Air M3 16GB / 512GB", 114900.0, "DELIVERED", "2024-03-20"),
                    ("ord-1002-1", "cust-1002", "Keychron K2 Wireless Mechanical Keyboard", 7499.0, "SHIPPED", "2024-05-02"),
                    ("ord-9001-1", "cust-9001", "Enterprise Cloud Gateway Controller", 350000.0, "DELIVERED", "2024-02-15"),
                ]
                invoices = [
                    ("inv-2001", "cust-1001", "ord-1001-1", 114900.0, "PAID", "2024-03-20"),
                    ("inv-2002", "cust-4821", "ord-4821-1", 24999.0, "PAID", "2024-04-12"),
                    ("inv-2003", "cust-4821", "ord-4821-2", 8995.0, "PAID", "2024-05-01"),
                    ("inv-2004", "cust-9001", "ord-9001-1", 350000.0, "PAID", "2024-02-15"),
                ]
                transactions = [
                    ("txn-001", "cust-1001", "ord-1001-1", "PAYMENT", 114900.0, "INR", "COMPLETED", "Payment for MacBook Air", "2024-03-20T10:15:00"),
                    ("txn-002", "cust-4821", "ord-4821-1", "PAYMENT", 24999.0, "INR", "COMPLETED", "Payment for Sony Headphones", "2024-04-12T14:30:00"),
                    ("txn-003", "cust-4821", "ord-4821-2", "PAYMENT", 8995.0, "INR", "COMPLETED", "Payment for Logitech Mouse", "2024-05-01T09:12:00"),
                ]
                tickets = [
                    ("tkt-101", "cust-4821", "Delivery package arrived with minor dent on outer carton", "LOW", "RESOLVED", "2024-04-13T11:00:00"),
                    ("tkt-102", "cust-1001", "Request invoice with corporate GSTIN details", "MEDIUM", "RESOLVED", "2024-03-22T16:45:00"),
                ]
                conn.executemany("INSERT INTO company_customers VALUES (?, ?, ?, ?, ?, ?, ?)", customers)
                conn.executemany("INSERT INTO company_orders VALUES (?, ?, ?, ?, ?, ?)", orders)
                conn.executemany("INSERT INTO company_invoices VALUES (?, ?, ?, ?, ?, ?)", invoices)
                conn.executemany("INSERT INTO company_transactions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", transactions)
                conn.executemany("INSERT INTO company_support_tickets VALUES (?, ?, ?, ?, ?, ?)", tickets)
                conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()


# Ensure DB is created on import (same behaviour as the original hackathon build).
init_company_db()


# ---------------------------------------------------------------------------
# Business operations (reachable only through the gateway -> tool executor)
# ---------------------------------------------------------------------------
def get_customer(customer_id: str) -> Dict[str, Any]:
    conn = _get_conn()
    try:
        cursor = conn.execute("SELECT * FROM company_customers WHERE customer_id = ?", (customer_id,))
        row = cursor.fetchone()
    finally:
        conn.close()
    if not row:
        raise ValueError(f"customer {customer_id} not found in company database")
    return dict(row)


def update_customer(customer_id: str, **fields) -> Dict[str, Any]:
    """Update contact fields on a customer record. Identity and balance fields
    (name, plan, wallet_balance) are intentionally not writable through tools."""
    allowed_fields = ("email", "phone")
    updates: list[str] = []
    values: list[Any] = []
    for key, value in fields.items():
        if key in allowed_fields:
            updates.append(f"{key} = ?")
            values.append(value)
    get_customer(customer_id)  # existence check / raises ValueError
    if not updates:
        return get_customer(customer_id)
    values.append(customer_id)
    conn = _get_conn()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(f"UPDATE company_customers SET {', '.join(updates)} WHERE customer_id = ?", values)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
    return get_customer(customer_id)


def export_customers(limit: int = 100) -> List[Dict[str, Any]]:
    """RESTRICTED bulk read. Policy must deny this for untrusted agents."""
    limit = max(1, min(int(limit), 100000))
    conn = _get_conn()
    try:
        rows = conn.execute("SELECT * FROM company_customers ORDER BY customer_id LIMIT ?", (limit,)).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def delete_customer(customer_id: str) -> Dict[str, Any]:
    """RESTRICTED and destructive. Removes the customer and dependent rows atomically."""
    cust = get_customer(customer_id)
    conn = _get_conn()
    try:
        conn.execute("BEGIN IMMEDIATE")
        for table, column in (
            ("company_support_tickets", "customer_id"),
            ("company_transactions", "customer_id"),
            ("company_invoices", "customer_id"),
            ("company_orders", "customer_id"),
            ("company_customers", "customer_id"),
        ):
            conn.execute(f"DELETE FROM {table} WHERE {column} = ?", (customer_id,))
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
    return {"customer_id": customer_id, "status": "deleted", "name": cust.get("name")}


def refund_customer(customer_id: str, amount: float, currency: str = "INR", reason: str = "") -> Dict[str, Any]:
    """Execute a refund atomically: write the ledger row and credit the wallet.

    Uses BEGIN IMMEDIATE so concurrent refunds cannot lose wallet updates.
    """
    if isinstance(amount, bool) or not isinstance(amount, (int, float)) or not math.isfinite(amount) or amount <= 0:
        raise ValueError("refund amount must be a positive, finite number")
    if currency not in ("INR", "USD", "EUR"):
        raise ValueError("unsupported currency")
    amount = float(amount)
    txn_id = f"txn_{uuid.uuid4().hex[:8]}"
    processed_at = _utcnow_iso()

    conn = _get_conn()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT wallet_balance FROM company_customers WHERE customer_id = ?", (customer_id,)).fetchone()
        if not row:
            raise ValueError(f"customer {customer_id} not found in company database")
        conn.execute(
            """INSERT INTO company_transactions
               (transaction_id, customer_id, order_id, type, amount, currency, status, reason, processed_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (txn_id, customer_id, None, "REFUND", amount, currency, "refunded",
             (reason or "Customer Support Refund")[:500], processed_at),
        )
        conn.execute(
            "UPDATE company_customers SET wallet_balance = wallet_balance + ? WHERE customer_id = ?",
            (amount, customer_id),
        )
        new_balance = float(
            conn.execute("SELECT wallet_balance FROM company_customers WHERE customer_id = ?", (customer_id,)).fetchone()[0]
        )
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()

    return {
        "transaction_id": txn_id,
        "customer_id": customer_id,
        "amount": amount,
        "currency": currency,
        "status": "refunded",
        "reason": reason,
        "updated_wallet_balance": round(new_balance, 2),
        "processed_at": processed_at,
    }


def create_support_ticket(customer_id: str, subject: str, description: str = "", priority: str = "MEDIUM") -> Dict[str, Any]:
    get_customer(customer_id)  # existence check
    priority = (priority or "MEDIUM").upper()
    if priority not in _VALID_PRIORITIES:
        raise ValueError("invalid ticket priority")
    tkt_id = f"tkt_{uuid.uuid4().hex[:6]}"
    created_at = _utcnow_iso()
    conn = _get_conn()
    try:
        conn.execute(
            """INSERT INTO company_support_tickets (ticket_id, customer_id, subject, priority, status, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (tkt_id, customer_id, subject[:120], priority, "OPEN", created_at),
        )
    finally:
        conn.close()
    return {
        "ticket_id": tkt_id,
        "customer_id": customer_id,
        "subject": subject[:120],
        "description": description[:2000],
        "priority": priority,
        "status": "OPEN",
        "created_at": created_at,
    }


def get_customer_orders(customer_id: str) -> List[Dict[str, Any]]:
    conn = _get_conn()
    try:
        rows = conn.execute(
            "SELECT * FROM company_orders WHERE customer_id = ? ORDER BY order_date DESC", (customer_id,)
        ).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def get_invoice(invoice_id: str) -> Dict[str, Any]:
    conn = _get_conn()
    try:
        row = conn.execute("SELECT * FROM company_invoices WHERE invoice_id = ?", (invoice_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        raise ValueError(f"invoice {invoice_id} not found")
    return dict(row)


def create_payment(recipient: str, amount: float, currency: str = "INR") -> Dict[str, Any]:
    pay_id = f"pay_{uuid.uuid4().hex[:8]}"
    return {
        "payment_id": pay_id,
        "recipient": recipient,
        "amount": amount,
        "currency": currency,
        "status": "processed",
        "processed_at": _utcnow_iso(),
    }


def export_financial_records() -> Dict[str, Any]:
    """RESTRICTED bulk export."""
    conn = _get_conn()
    try:
        invoices = [dict(r) for r in conn.execute("SELECT * FROM company_invoices").fetchall()]
        txns = [dict(r) for r in conn.execute("SELECT * FROM company_transactions").fetchall()]
    finally:
        conn.close()
    return {"invoices": invoices, "transactions": txns}


def get_all_transactions(customer_id: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = _get_conn()
    try:
        if customer_id:
            rows = conn.execute(
                "SELECT * FROM company_transactions WHERE customer_id = ? ORDER BY processed_at DESC", (customer_id,)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM company_transactions ORDER BY processed_at DESC").fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Explorer / dashboard helpers (admin console only)
# ---------------------------------------------------------------------------
def get_database_overview() -> Dict[str, Any]:
    conn = _get_conn()
    try:
        counts = {}
        for table in TABLES:
            counts[table] = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        conn.close()
    return {
        "status": "online",
        "database_type": "SQLite (protected enterprise storage)",
        "table_counts": counts,
        "last_synced": _utcnow_iso(),
    }


def get_table_rows(table_name: str, limit: int = 50) -> List[Dict[str, Any]]:
    actual_table = _TABLE_ALIASES.get((table_name or "").lower())
    if not actual_table:
        raise ValueError(f"Unknown table '{table_name}'")
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        raise ValueError("limit must be an integer")
    limit = max(1, min(limit, 200))
    order_col = _ORDER_COLUMNS[actual_table]
    conn = _get_conn()
    try:
        rows = conn.execute(f"SELECT * FROM {actual_table} ORDER BY {order_col} LIMIT ?", (limit,)).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def get_customer_full_profile(customer_id: str) -> Dict[str, Any]:
    cust = get_customer(customer_id)
    orders = get_customer_orders(customer_id)
    transactions = get_all_transactions(customer_id)
    conn = _get_conn()
    try:
        tickets = [dict(r) for r in conn.execute(
            "SELECT * FROM company_support_tickets WHERE customer_id = ? ORDER BY created_at DESC", (customer_id,)
        ).fetchall()]
    finally:
        conn.close()
    return {"customer": cust, "orders": orders, "transactions": transactions, "tickets": tickets}


def reset_company_db() -> Dict[str, Any]:
    """Reset the company database to its initial seed state (admin-only, audited)."""
    init_company_db(force_reseed=True)
    return {"status": "reset_successful", "overview": get_database_overview()}
