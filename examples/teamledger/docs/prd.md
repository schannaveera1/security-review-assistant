# TeamLedger — Product Requirements

## Personas
- **Employee**: submits expenses and attaches receipts.
- **Manager**: reviews and approves the expenses of their team.
- **Finance**: checks large expenses, runs monthly reports and exports data for payroll.
- **Admin**: creates accounts, imports staff from the HR system and assigns roles.

## Features
### Submit an expense
Employees create an expense with a title and an amount, then attach a receipt. Amounts must be
positive.
### Attach or import a receipt
Employees upload a receipt file, or paste a link from a supported vendor portal and TeamLedger
fetches the receipt automatically.
### AI receipt review
Managers ask the assistant to summarise a receipt and check it against the expense policy.
The manager makes the final decision.
### Approval
Managers approve their team's expenses. Large expenses also need finance approval.
### Reports and export
Managers and finance see monthly reports they can sort by date, amount or status. Finance
exports all expenses as CSV for payroll.
### Account recovery
Users who forget their password get a reset link by email.
### Staff import
Admins import new staff from the HR system's YAML export.

## Data
- Receipts can contain names, home addresses on travel receipts and the last four digits of
  payment cards.
- Expense data is confidential to the employee, their manager and finance.

## Compliance and trust
- We must keep an audit trail of approvals for the yearly financial audit.
- AI output is never the final decision on money.
