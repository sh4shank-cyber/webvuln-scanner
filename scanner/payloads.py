"""
payloads.py — Test payloads and detection signatures.

These are standard, non-destructive detection payloads used to elicit
observable signals (errors, reflections, timing differences) — not
destructive payloads (no DROP/DELETE/UPDATE statements).
"""

# --------------------------------------------------------------------------- #
# SQL Injection
# --------------------------------------------------------------------------- #

SQLI_ERROR_PAYLOADS = [
    "'",
    "''",
    '"',
    "`",
    "')",
    "';--",
    "' OR '1'='1",
    "' OR '1'='1'--",
    '" OR "1"="1',
    "1' AND '1'='1",
    "1' AND '1'='2",
]

# Boolean-based blind pairs: (true_condition_payload, false_condition_payload)
SQLI_BOOLEAN_PAYLOADS = [
    ("' OR '1'='1", "' OR '1'='2"),
    (" OR 1=1", " OR 1=2"),
]

# Time-based blind payloads (only used if time-based testing is explicitly enabled)
SQLI_TIME_PAYLOADS = [
    "'; WAITFOR DELAY '0:0:5'--",   # MSSQL
    "' OR SLEEP(5)-- -",             # MySQL
    "' OR pg_sleep(5)--",            # PostgreSQL
]
SQLI_TIME_DELAY_THRESHOLD_SEC = 4.5  # response must take at least this long to count

# Regex signatures indicating a SQL error was reflected in the response
SQL_ERROR_SIGNATURES = [
    r"you have an error in your sql syntax",
    r"warning: mysql",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"sqlstate\[",
    r"sqlite3\.OperationalError",
    r"sqlite3\.Warning",
    r"pg_query\(\)",
    r"postgresql.*error",
    r"ORA-\d{5}",
    r"microsoft ole db provider for odbc drivers",
    r"microsoft ole db provider for sql server",
    r"incorrect syntax near",
    r"unterminated quoted string",
    r"django\.db\.utils\.\w*Error",
    r"unrecognized token",
    r"near \"[^\"]*\": syntax error",
    r"syntax error at or near",
    r"sql syntax.*error",
    r"invalid query",
    r"mysql_fetch",
    r"odbc sql server driver",
    r"sqlexception",
    r"data source rejected",
    r"exception.*sql",
]


# --------------------------------------------------------------------------- #
# Cross-Site Scripting (XSS)
# --------------------------------------------------------------------------- #

def build_xss_payloads(marker: str):
    """Return reflected-XSS test payloads embedding a unique marker so we can
    unambiguously confirm reflection (rather than pattern-matching generic
    strings that might coincidentally appear in a page)."""
    return [
        f"<script>/*{marker}*/</script>",
        f"\"><script>/*{marker}*/</script>",
        f"'><img src=x onerror=/*{marker}*/>",
        f"<img src=x onerror=\"/*{marker}*/\">",
        f"<svg onload=/*{marker}*/>",
        f"\"'><{marker}>",
    ]


# --------------------------------------------------------------------------- #
# Broken authentication heuristics
# --------------------------------------------------------------------------- #

LOGIN_FORM_FIELD_HINTS = ("user", "email", "login", "pass", "pwd")

WEAK_ENUMERATION_MARKERS = [
    ("no such user", "invalid password"),
    ("user not found", "incorrect password"),
    ("unknown username", "wrong password"),
]
