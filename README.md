# AUTONOMIA AI

Experimental v0.4 local-first agent coordination framework. Python 3.11+, SQLite 3.38+, standard library only.

## Quick start

```python
from audited_coordinator import AuditedCoordinator
c = AuditedCoordinator('demo.db')
token = c.register('demo-agent')
c.add('demo-task', approved=True)
lease = c.claim('demo-task', 'demo-agent', token)
if lease:
    c.complete('demo-task', 'demo-agent', lease, 'synthetic receipt')
```

Use a fresh database. Run `python -m unittest discover -v`. Older modules are historical examples. See SECURITY.md for limitations. MIT licensed.
