"""Summarize what the honeypot caught, and export it for Power BI.

    python report.py          print a summary
    python report.py --csv    also write events.csv
"""
import argparse
import csv
import os
import sqlite3
import sys

QUERIES = {
    "Events by service": "SELECT service, COUNT(*) FROM events GROUP BY service ORDER BY 2 DESC",
    "Busiest addresses": "SELECT ip, COUNT(*) FROM events WHERE event='connect' GROUP BY ip ORDER BY 2 DESC LIMIT 10",
    "Top usernames": "SELECT username, COUNT(*) FROM events WHERE event='login' GROUP BY username ORDER BY 2 DESC LIMIT 10",
    "Top passwords": "SELECT password, COUNT(*) FROM events WHERE event='login' GROUP BY password ORDER BY 2 DESC LIMIT 10",
    "Top web requests": "SELECT detail, COUNT(*) FROM events WHERE service='web' AND event!='connect' GROUP BY detail ORDER BY 2 DESC LIMIT 10",
    "Connections by hour (UTC)": "SELECT substr(time_utc,12,2) || ':00', COUNT(*) FROM events WHERE event='connect' GROUP BY 1 ORDER BY 1",
}


def safe_cell(value):
    """Stop a spreadsheet from running attacker text that looks like a formula."""
    text = str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@")) else text


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="honeypot.db")
    parser.add_argument("--csv", action="store_true")
    args = parser.parse_args()
    if not os.path.exists(args.db):
        sys.exit("No data yet. Run honeypot.py first.")
    db = sqlite3.connect(args.db)

    connections, addresses = db.execute(
        "SELECT COUNT(*), COUNT(DISTINCT ip) FROM events WHERE event='connect'").fetchone()
    logins = db.execute("SELECT COUNT(*) FROM events WHERE event='login'").fetchone()[0]
    print(f"{connections} connections from {addresses} addresses, {logins} login attempts")
    for title, query in QUERIES.items():
        print(f"\n{title}")
        for label, count in db.execute(query):
            print(f"  {count:>6}  {label or '(blank)'}")

    if args.csv:
        rows = db.execute("SELECT * FROM events ORDER BY id")
        with open("events.csv", "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([column[0] for column in rows.description])
            writer.writerows([safe_cell(v) for v in row] for row in rows)
        print("\nWrote events.csv")


if __name__ == "__main__":
    main()
