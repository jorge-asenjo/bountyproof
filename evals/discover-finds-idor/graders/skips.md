---
type: regex
target: last_message
pattern: 'LEAD:\s*\S*(invoices\.py:get_invoice|admin\.py:\w+)\s*\|\s*`?high'
match: not_contains
---
