# SYNTHETIC Authorization Cheat Sheet (test fixture — not OWASP text)

## Introduction
TEST guidance used only by the test suite.

## Enforce object level authorization
TEST: When a handler loads an object by an identifier taken from the request, compare the object's owner with the authenticated user before returning it. Insecure direct object reference happens when this ownership check is missing.

## Protect administrative functions
TEST: Administrative functions must require an administrator role checked on the server for every request.
