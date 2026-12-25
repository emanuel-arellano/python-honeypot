# Honeypot

A small Python honeypot that imitates Telnet, FTP and web logins, and records who tries to get in.

No real user has a reason to connect to it, so every visitor is worth a look. No login ever succeeds, and nothing a visitor sends is ever run.

## What it records

- Time, IP address and service for each connection
- Usernames and passwords tried
- FTP commands and web requests, including the visitor's browser or tool name

Everything is stored in a SQLite database. `report.py` summarizes it and exports a CSV for Power BI.

## Run it

You need Python 3.10 or newer. There is nothing else to install.

```
python honeypot.py
```

By default, only your own computer can connect. Open http://127.0.0.1:8080 and try to log in, then stop the honeypot with Ctrl+C and run:

```
python report.py
python report.py --csv
```

Run the tests with `python test_honeypot.py`.

| Service | Port |
|---|---|
| Telnet | 2323 |
| FTP | 2121 |
| Web | 8080 |

## Running it on the internet

`python honeypot.py --public` accepts connections from anyone. Only use it on a separate cloud server that holds nothing else, never on a home, school or work network.

## Safety choices

- Input is only stored as text and never executed
- Database queries use parameters, which prevents SQL injection
- Limits on time, input size, connections per address and saved rows
- CSV export neutralizes text that a spreadsheet could run as a formula
- Uses ports above 1024, so it doesn't need administrator rights

## Limits

- It imitates only the login step, so it can't show what an attacker would do next
- A careful attacker could tell that it's fake
- An IP address shows where a connection came from, not who was behind it

## Results

Running on a private Azure Linux server. It isn't open to the public yet, and findings will be added once it has collected real data.
