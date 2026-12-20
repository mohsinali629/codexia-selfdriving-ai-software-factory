"""Dependency graph and immutable end-of-day views over the live fleet."""
import copy
from domain import Domain, fields, identity, matches, package, parse, require


class Fleet(Domain):
    def __init__(self):
        super().__init__()
        self._init_history()

    def reset(self, body):
        super().reset(body)
        self._init_history()

    def _init_history(self):
        self.requirements = {}
        self.snapshots = {}
        self.earliest = 0

    def snapshot(self):
        # Scans and changes replace complete records. Publication alone adds
        # entries to existing exposure maps, so copy those maps on write.
        view = copy.copy(self)
        for attr in ("deployments", "open", "running", "spelling", "advisories"):
            setattr(view, attr, getattr(self, attr).copy())
        view.snapshots = {}
        return view

    def at(self, raw):
        matches(raw, r"[0-9]+")
        day = int(raw.lstrip("0") or "0")
        require(self.earliest <= day <= self.day)
        if day == self.day:
            return self
        # A day without accepted writes inherits the preceding snapshot,
        # but overdue flags and risk must use the requested day.
        previous = max(d for d in self.snapshots if d <= day)
        view = copy.copy(self.snapshots[previous])
        view.day = day
        return view

    def prepare(self, caller, method, path, query, body):
        if method == "POST" and path == "/releases" and isinstance(body, dict):
            base = body.copy()
            dependencies = base.pop("requires", [])
            apply = super().prepare(caller, method, path, query, base)
            eco = base.get("ecosystem", "plain")
            pkg = eco, base["package"]
            key = pkg, parse(eco, base["version"])
            edges = {}
            require(isinstance(dependencies, list) and len(dependencies) <= 10)
            for item in dependencies:
                fields(item, "package range")
                package(item["package"])
                target = eco, item["package"]
                require(target != pkg and target not in edges)
                bounds = item["range"]
                fields(bounds, "introduced fixed")
                lo, hi = (parse(eco, bounds[k]) if bounds[k] is not None else None
                          for k in ("introduced", "fixed"))
                require(lo is None or hi is None or lo < hi)
                edges[target] = lo, hi

            def release():
                status, value = apply()
                if edges:
                    self.requirements[key] = edges
                value["release"]["requires"] = dependencies
                return status, value
            action = release
        else:
            action = super().prepare(caller, method, path, query, body)

        if method == "GET":
            if "as_of" in query and (path in ("/exposures", "/summary")
                                     or path.startswith("/deployments/")):
                view = self.at(query["as_of"])
                return Domain.prepare(view, caller, method, path, query, body)
            return action

        def write():
            previous = self.snapshot() if body["day"] > self.day else None
            result = action()
            if previous is not None:
                self.snapshots[previous.day] = previous
            return result
        return write

    def publish(self, intervals, body):
        pkg = identity(body)
        for did, installed in self.running.items():
            if pkg in installed:
                self.open[did] = self.open[did].copy()
        return super().publish(intervals, body)

    def roots(self, did):
        installed = self.running[did]
        graph = {pkg: self.requirements.get((pkg, v), {}).keys() & installed.keys()
                 for pkg, v in installed.items()}
        roots = {pkg: [] for pkg in installed}
        for root in sorted(set(graph).difference(*graph.values())):
            pending, visited = [root], set()
            while pending:
                node = pending.pop()
                if node not in visited:
                    visited.add(node)
                    roots[node].append(root[1])
                    pending.extend(graph[node] - visited)
        return roots

    def page(self, *args):
        status, value = super().page(*args)
        seen = {}
        for row in value["exposures"]:
            did = row["deployment_id"]
            if did not in seen:
                seen[did] = self.roots(did)
            row["via"] = seen[did][identity(row)]
        return status, value

    def plan(self, _, body):
        from planner import choose
        day, slots = body["day"], body["slots"]
        require(day not in self.planned, 409, "already_planned")
        upgrades = choose(self, day, slots) if slots else []
        self.planned.add(day)
        return 201, {"plan": dict(body, upgrades=upgrades)}
