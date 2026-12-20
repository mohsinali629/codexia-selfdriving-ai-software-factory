"""Current projections plus corrections to immutable end-of-day snapshots."""
import re
from collections import defaultdict
from heapq import merge

from domain import (Domain, affected, deadline, fields, identifier, identity,
                    integer, matches, parse, require)
from fleet import Fleet


class Timeline(Fleet):
    def _init_history(self):
        super()._init_history()
        self.floor = 0
        self.acceptances = defaultdict(list)
        self.flags = {}
        self.scans = defaultdict(list)
        self.coverage = []
        self.late = defaultdict(list)
        self.sequence = 0

    def prepare(self, caller, method, path, query, body):
        if method == "GET":
            action = Domain.prepare(self, caller, method, path, query, body)
            if "as_of" not in query:
                if path in ("/summary", "/exposures"):
                    require("known" not in query)
                return action
            if path.startswith("/advisories/"):
                return action
            base = self.at(query["as_of"])
            known = self.day
            if "known" in query:
                require(path in ("/summary", "/exposures"))
                matches(query["known"], r"[0-9]+")
                known = int(query["known"].lstrip("0") or "0")
                require(max(base.day, self.floor) <= known <= self.day)
            view = self.corrected(base, known)
            return Domain.prepare(view, caller, method, path, query, body)

        match = re.fullmatch(r"/advisories/([^/]+)/(amendments|withdrawal|exploited)", path)
        role, team = caller
        if match:
            aid, op = match.groups()
            require(role == "feed", 403, "forbidden")
            require(aid in self.advisories, 404, "not_found")
            action = self.revision(aid, op, body)
        elif path == "/acceptances":
            require(role in ("team", "ops"), 403, "forbidden")
            fields(body, "deployment_id advisory_id day until")
            identifier(body["deployment_id"])
            identifier(body["advisory_id"])
            integer(body["day"], 0)
            integer(body["until"], body["day"])
            action = lambda: self.accept(team, body)
        else:
            return super().prepare(caller, method, path, query, body)

        def apply():
            before = self.snapshot() if body["day"] > self.day else None
            result = action()
            if before is not None:
                self.snapshots[self.day] = before
            return result
        return apply

    def accept(self, team, body):
        did, aid = body["deployment_id"], body["advisory_id"]
        require(self.visible(did, team), 404, "not_found")
        require(aid in self.open[did], 409, "not_exposed")
        self.acceptances[did, aid].append((body["day"], body["until"]))
        record = body.copy()
        record["from"] = record.pop("day")
        return 201, {"acceptance": record}

    def accepted_until(self, did, aid, day):
        periods = self.acceptances.get((did, aid))
        if not periods:
            return None
        return max((end for start, end in periods if start <= day <= end), default=None)

    def publish(self, intervals, body):
        status, result = super().publish(intervals, body)
        adv = result["advisory"]
        adv.update(amended_day=None, withdrawn_day=None)
        self.record_ranges(adv, body["day"], intervals)
        return status, result

    def record_ranges(self, adv, day, spans):
        self.sequence += 1
        self.coverage.append((day, self.sequence, identity(adv), adv["advisory_id"], spans))

    def revision(self, aid, op, body):
        require(isinstance(body, dict) and "day" in body)
        day = body["day"]
        integer(day, 0)
        adv = self.advisories[aid]
        pkg = identity(adv)
        spans = None
        if op == "amendments":
            require(len(body) > 1 and body.keys() <= {"day", "ranges", "severity"})
            if "severity" in body:
                integer(body["severity"], 0, 100)
            if "ranges" in body:
                ranges = body["ranges"]
                require(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
                spans = []
                for item in ranges:
                    fields(item, "introduced fixed")
                    lo, hi = (parse(pkg[0], item[k]) if item[k] is not None else None
                              for k in ("introduced", "fixed"))
                    require(lo is None or hi is None or lo < hi)
                    spans.append((lo, hi))
        elif op == "withdrawal":
            fields(body, "day")
            spans = []
        else:
            require(body.keys() <= {"day", "since"})
            since = body.get("since", day)
            integer(since, 0, day)

        def apply():
            require(adv["withdrawn_day"] is None, 409, "withdrawn")
            if op == "exploited":
                require(adv["exploited_day"] is None, 409, "already_exploited")
                require(since >= adv["published_day"], 409, "before_publication")
                changed = dict(adv, exploited_day=since)
                self.flags[aid] = (day, since)
            elif op == "withdrawal":
                changed = dict(adv, withdrawn_day=day)
            else:
                changed = dict(adv, amended_day=day)
                changed.update({k: v for k, v in body.items() if k != "day"})
            self.advisories[aid] = changed
            if spans is not None:
                self.record_ranges(changed, day, spans)
                self.intervals[pkg][aid] = spans
                for v, ids in self.hits[pkg].items():
                    if affected(v, spans):
                        ids.add(aid)
                    else:
                        ids.discard(aid)
                for did, running in self.running.items():
                    if pkg not in running:
                        continue
                    entries = self.open[did].copy()
                    if aid in self.hits[pkg][running[pkg]]:
                        entries.setdefault(aid, day)
                    else:
                        entries.pop(aid, None)
                    self.open[did] = entries
            return 200, {"advisory": changed}
        return apply

    def scan(self, did, day, running, spelling):
        require(all(v in self.releases.get(p, {}) for p, v in running.items()), 409, "unknown_release")
        self.sequence += 1
        received = max(day, self.day)
        self.scans[did].append((day, self.sequence, None, running, spelling, received))
        if day >= self.day:
            return super().scan(did, day, running, spelling)
        self.late[did].append((day, received))
        self.rebuild(self, did, received)
        return 200, {"deployment": self.deployments[did]}

    def rebuild(self, view, did, known):
        # Replay only the affected deployment. A sequence number breaks ties
        # between coverage edits and scans effective on the same day.
        scans = sorted(s for s in self.scans[did] if s[-1] <= known)
        intervals = defaultdict(dict)
        running, spelling, opened, last = {}, {}, {}, None
        for event in merge(self.coverage, scans):
            day, _, pkg, *data = event
            if day > view.day:
                break
            if pkg is None:
                running, spelling, _ = data
                last = day
                opened = {aid: opened.get(aid, day) for p, v in running.items()
                          for aid, spans in intervals[p].items() if affected(v, spans)}
            else:
                aid, spans = data
                intervals[pkg][aid] = spans
                if pkg in running and affected(running[pkg], spans):
                    opened.setdefault(aid, day)
                else:
                    opened.pop(aid, None)
        view.open[did] = opened
        view.running[did] = running
        view.spelling[did] = spelling
        packages = [dict(ecosystem=e, package=p, version=spelling[e, p]) for e, p in sorted(running)]
        view.deployments[did] = dict(view.deployments[did], packages=packages, last_scan_day=last)

    def corrected(self, base, known):
        if base is self:
            return self
        view = base.snapshot()
        for did, arrivals in self.late.items():
            if any(day <= view.day < received <= known for day, received in arrivals):
                self.rebuild(view, did, known)
        for aid, (received, since) in self.flags.items():
            if since <= view.day < received <= known:
                view.advisories[aid] = dict(view.advisories[aid], exploited_day=since)
        return view

    def page(self, *args):
        status, result = super().page(*args)
        for row in result["exposures"]:
            until = self.accepted_until(row["deployment_id"], row["advisory_id"], self.day)
            row["accepted_until"] = until
            if until is not None:
                row["overdue"] = False
        return status, result

    def summary(self):
        status, result = super().summary()
        for did, aid in self.acceptances:
            if aid not in self.open[did] or self.accepted_until(did, aid, self.day) is None:
                continue
            adv = self.advisories[aid]
            late = self.day > self.open[did][aid] + deadline(adv["severity"])
            weight = self.deployments[did]["criticality"] * adv["severity"]
            result["overdue"] -= late
            result["risk"] -= weight * (10 if adv["exploited_day"] is not None else 1) * (5 if late else 1)
        return status, result

    def plan(self, _, body):
        from policy import choose
        day, slots = body["day"], body["slots"]
        require(day not in self.planned, 409, "already_planned")
        upgrades = choose(self, day, slots) if slots else []
        self.planned.add(day)
        return 201, {"plan": dict(body, upgrades=upgrades)}
