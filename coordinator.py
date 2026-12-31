from dataclasses import dataclass
from threading import Lock

@dataclass
class Task:
    approved: bool = False
    owner: str | None = None
    evidence: str | None = None

class Coordinator:
    def __init__(self):
        self.tasks = {}
        self.lock = Lock()

    def add(self, key, approved=False):
        with self.lock:
            if key in self.tasks:
                raise ValueError('duplicate task')
            self.tasks[key] = Task(approved)

    def claim(self, key, agent):
        with self.lock:
            t = self.tasks[key]
            if not agent or not t.approved or t.owner or t.evidence:
                return False
            t.owner = agent
            return True

    def complete(self, key, agent, evidence):
        with self.lock:
            t = self.tasks[key]
            if not agent or t.owner != agent or not evidence.strip() or t.evidence:
                raise ValueError('invalid completion')
            t.evidence = evidence
            t.owner = None
