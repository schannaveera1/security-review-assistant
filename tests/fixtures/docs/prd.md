# Billing Portal — Product Requirements

## Personas
- **Customer**: views and downloads their own invoices.
- **Billing admin**: manages user accounts and investigates payment issues.

## Features
### Invoice viewing
Customers see a list of their invoices and can open any invoice by ID.
### Invoice search
Customers search invoices by customer name.
### Admin user management
Billing admins list all users.

## Data
Invoices contain names, billing addresses, and the last four digits of cards.

## Compliance
We process card data through a PCI-compliant processor; we must not store full card numbers.
