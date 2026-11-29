# Security policy

## Scope

This repository is an educational portfolio project. It uses simulated threat-intelligence records and Windows event logs; it does not connect to production systems by default.

## Reporting a vulnerability

Please do not open a public issue for a suspected security vulnerability. Use GitHub's private vulnerability reporting for this repository when available. If it is unavailable, contact the repository owner privately through the email address on the owner's GitHub profile and include:

- a clear description of the issue;
- reproducible steps or a minimal proof of concept;
- the potential impact; and
- any suggested mitigation.

Please do not include secrets, personal data, or live production logs in a report.

## Safety note

The `disable_account` tool is simulated. Any production integration must add its own authentication, authorization, audit logging, input validation, rate limiting, and approval controls.
