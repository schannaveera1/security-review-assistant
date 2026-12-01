# Billing Portal — Engineering Requirements

## Overview
A Flask web service backed by SQLite that lets customers view their invoices.

## Components
- **Web API** (Flask): customer and admin endpoints.
- **Billing DB** (SQLite): users, invoices. Stores password hashes and invoice PII.

## Authentication
Users log in with username and password. Passwords MUST be stored as bcrypt hashes.
Sessions use signed cookies with a randomly generated secret key loaded from the environment.

## Authorization
Customers may only read their own invoices. All `/admin/*` endpoints require the `admin` role.

## Operations
An admin diagnostic endpoint checks connectivity to payment processors.
