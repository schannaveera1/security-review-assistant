# SYNTHETIC SQL Injection Prevention Cheat Sheet (test fixture — not OWASP text)

## Defense: parameterized queries
TEST: Build SQL with prepared statements and bound parameters; never concatenate or format user input into a query string.
