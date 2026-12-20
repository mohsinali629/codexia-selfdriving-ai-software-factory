"""Fleet rules. The journal serializes prepare, retry/time checks and execution."""
import re
from collections import defaultdict


class Error(Exception):
    pass


def require(ok, status=422, code="validation_failed"):
    if not ok:
        raise Error(status, code)


def fields(obj, names):
    require(isinstance(obj, dict) and obj.keys() == set(names.split()))


def integer(value, low, high=None):
    require(type(value) is int and low <= value and (high is None or value <= high))


def matches(value, pattern):
    require(isinstance(value, str) and re.fullmatch(pattern, value))


def identifier(value):
    matches(value, r"[A-Za-z0-9_.:-]{1,64}")


def package(value):
    matches(value, r"[a-z0-9][a-z0-9-]{0,63}")


def version(value):
    part = r"(?:0|[1-9][0-9]{0,8})"
    matches(value, rf"{part}\.{part}\.{part}")
    return tuple(map(int, value.split(".")))


def token(value):
    require(isinstance(value, str) and value)


def settings(obj):
    if "criticality" in obj:
        integer(obj["criticality"], 1, 5)
    if "windows" in obj:
        days = obj["windows"]
        require(isinstance(days, list) and days)
        for day in days:
            integer(day, 0, 6)
        require(len(set(days)) == len(days))


def affected(v, intervals):
    return any((lo is None or lo <= v) and (hi is None or v < hi)
               for lo, hi in intervals)


def deadline(severity):
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


# method, path, permitted roles, handler
ROUTES = [
    ("POST", "/tokens", ("ops",), "rotate"),
    ("POST", "/releases", ("feed",), "release"),
    ("POST", "/advisories", ("feed",), "publish"),
    ("POST", "/advisories/([^/]+)/exploited", ("feed",), "exploit"),
    ("GET", "/advisories/([^/]+)", ("ops",), "advisory"),
    ("POST", "/deployments/([^/]+)/scans", ("scanner",), "scan"),
    ("POST", "/deployments/([^/]+)/changes", ("ops",), "change"),
    ("GET", "/deployments/([^/]+)", ("ops", "team"), "deployment"),
    ("GET", "/exposures", ("ops", "team"), "exposures"),
    ("GET", "/summary", ("ops",), "summary"),
    ("POST", "/plans", ("ops",), "plan"),
]


class Domain:
    def __init__(self):
        self.day = 0
        self.tokens = {}
        self.used = set()
        self.deployments = {}
        self.running = {}
        self.open = {}
        self.advisories = {}
        self.intervals = defaultdict(dict)
        self.releases = defaultdict(dict)  # package -> text -> numeric version
        self.hits = defaultdict(dict)  # package -> text -> affected advisory ids
        self.planned = set()

    def reset(self, body):
        fields(body, "teams deployments feed_token scanner_token ops_token")
        require(isinstance(body["teams"], list) and isinstance(body["deployments"], list))
        fresh = Domain()
        identities = {(role, None): body[role + "_token"] for role in ("ops", "feed", "scanner")}
        for team in body["teams"]:
            fields(team, "team_id token")
            identifier(team["team_id"])
            owner = ("team", team["team_id"])
            require(owner not in identities)
            identities[owner] = team["token"]
        for owner, value in identities.items():
            token(value)
            require(value not in fresh.tokens)
            fresh.tokens[value] = owner
            fresh.used.add(value)
        for dep in body["deployments"]:
            fields(dep, "deployment_id team_id criticality windows")
            did = dep["deployment_id"]
            identifier(did)
            identifier(dep["team_id"])
            require(did not in fresh.deployments and ("team", dep["team_id"]) in identities)
            settings(dep)
            fresh.deployments[did] = dict(dep, packages=[], last_scan_day=None)
            fresh.running[did] = {}
            fresh.open[did] = {}
        self.__dict__ = fresh.__dict__

    def authenticate(self, value):
        require(value in self.tokens, 401, "unauthenticated")
        return self.tokens[value]

    def visible(self, did, team):
        return did in self.deployments and (team is None or self.deployments[did]["team_id"] == team)

    def prepare(self, caller, method, path, query, body):
        role, team = caller
        for verb, pattern, allowed, action in ROUTES:
            if verb == method and (match := re.fullmatch(pattern, path)):
                break
        else:
            raise Error(404, "not_found")
        require(role in allowed, 403, "forbidden")
        key = match[1] if match.groups() else None
        if key is not None:
            known = key in self.advisories if path.startswith("/advisories/") else self.visible(key, team)
            require(known, 404, "not_found")
        if method == "GET":
            if action == "deployment":
                return lambda: (200, {"deployment": self.deployments[key]})
            if action == "advisory":
                return lambda: (200, {"advisory": self.advisories[key]})
            if action == "summary":
                return self.summary
            return self.exposure_query(team, query)

        require(isinstance(body, dict) and "day" in body)
        integer(body["day"], 0)
        if action == "rotate":
            target = "role" if "role" in body else "team_id"
            fields(body, "day token " + target)
            token(body["token"])
            if target == "role":
                require(body[target] in ("feed", "scanner"))
            else:
                identifier(body[target])
        elif action == "release":
            fields(body, "day package version")
            package(body["package"])
            version(body["version"])
        elif action == "publish":
            fields(body, "day package advisory_id ranges severity likelihood")
            identifier(body["advisory_id"])
            package(body["package"])
            integer(body["severity"], 0, 100)
            integer(body["likelihood"], 0, 1000)
            ranges = body["ranges"]
            require(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
            intervals = []
            for item in ranges:
                fields(item, "introduced fixed")
                lo, hi = (version(item[k]) if item[k] is not None else None
                          for k in ("introduced", "fixed"))
                require(lo is None or hi is None or lo < hi)
                intervals.append((lo, hi))
            return lambda: self.publish(intervals, body)
        elif action == "exploit":
            fields(body, "day")
        elif action == "scan":
            fields(body, "day packages")
            require(isinstance(body["packages"], list))
            names = set()
            for item in body["packages"]:
                fields(item, "package version")
                package(item["package"])
                version(item["version"])
                require(item["package"] not in names)
                names.add(item["package"])
        elif action == "change":
            require(len(body) > 1 and body.keys() <= {"day", "criticality", "windows"})
            settings(body)
        elif action == "plan":
            fields(body, "day slots")
            integer(body["slots"], 0, 1000)
        return lambda: getattr(self, action)(key, body)

    def rotate(self, _, body):
        owner = (body.get("role", "team"), body.get("team_id"))
        old = next((t for t, c in self.tokens.items() if c == owner), None)
        require(old is not None, 404, "not_found")
        value = body["token"]
        require(value not in self.used, 409, "token_taken")
        del self.tokens[old]
        self.tokens[value] = owner
        self.used.add(value)
        return 200, {"token": {k: v for k, v in body.items() if k != "token"}}

    def release(self, _, body):
        pkg, text = body["package"], body["version"]
        require(text not in self.releases.get(pkg, {}), 409, "already_released")
        v = version(text)
        self.releases[pkg][text] = v
        self.hits[pkg][text] = {a for a, spans in self.intervals[pkg].items() if affected(v, spans)}
        return 201, {"release": body}

    def publish(self, intervals, body):
        aid, pkg = body["advisory_id"], body["package"]
        require(aid not in self.advisories, 409, "already_exists")
        adv = dict(body, exploited_day=None)
        adv["published_day"] = adv.pop("day")
        self.advisories[aid] = adv
        self.intervals[pkg][aid] = intervals
        for text, v in self.releases[pkg].items():
            if affected(v, intervals):
                self.hits[pkg][text].add(aid)
        for did, running in self.running.items():
            if pkg in running and aid in self.hits[pkg][running[pkg]]:
                self.open[did][aid] = body["day"]
        return 201, {"advisory": adv}

    def exploit(self, aid, body):
        adv = self.advisories[aid]
        require(adv["exploited_day"] is None, 409, "already_exploited")
        adv = dict(adv, exploited_day=body["day"])
        self.advisories[aid] = adv
        return 200, {"advisory": adv}

    def scan(self, did, body):
        running = {p["package"]: p["version"] for p in body["packages"]}
        require(all(v in self.releases.get(p, {}) for p, v in running.items()), 409, "unknown_release")
        old = self.open[did]
        self.open[did] = {a: old.get(a, body["day"]) for p, v in running.items()
                          for a in self.hits[p][v]}
        self.running[did] = running
        packages = sorted(body["packages"], key=lambda p: p["package"])
        dep = dict(self.deployments[did], packages=packages, last_scan_day=body["day"])
        self.deployments[did] = dep
        return 200, {"deployment": dep}

    def change(self, did, body):
        dep = self.deployments[did] | {k: v for k, v in body.items() if k != "day"}
        self.deployments[did] = dep
        return 200, {"deployment": dep}

    def exposure_query(self, team, query):
        selected = query.get("deployment_id")
        if selected is not None:
            require(self.visible(selected, team), 404, "not_found")
        raw = query.get("limit", "100")
        matches(raw, r"0*[1-9][0-9]{0,2}")
        limit = int(raw.lstrip("0"))
        integer(limit, 1, 500)
        cursor = ("", "")
        if "after" in query:
            cursor = tuple(query["after"].split("/"))
            require(len(cursor) == 2)
            for part in cursor:
                identifier(part)
        return lambda: self.page(team, selected, cursor, limit)

    def page(self, team, selected, cursor, limit):
        rows = []
        for did in sorted(self.open) if selected is None else [selected]:
            if did < cursor[0] or not self.visible(did, team):
                continue
            for aid in sorted(self.open[did]):
                if (did, aid) <= cursor:
                    continue
                if len(rows) == limit:
                    return 200, {"exposures": rows, "has_more": True}
                adv = self.advisories[aid]
                pkg = adv["package"]
                opened = self.open[did][aid]
                due = opened + deadline(adv["severity"])
                rows.append(dict(deployment_id=did, advisory_id=aid, package=pkg,
                                 version=self.running[did][pkg], opened_day=opened,
                                 fix_by=due, exploited=adv["exploited_day"] is not None,
                                 overdue=self.day > due))
        return 200, {"exposures": rows, "has_more": False}

    def summary(self):
        count = late = exploited = risk = 0
        for did, entries in self.open.items():
            criticality = self.deployments[did]["criticality"]
            count += len(entries)
            for aid, opened in entries.items():
                adv = self.advisories[aid]
                overdue = self.day > opened + deadline(adv["severity"])
                flagged = adv["exploited_day"] is not None
                late += overdue
                exploited += flagged
                risk += criticality * adv["severity"] * (10 if flagged else 1) * (5 if overdue else 1)
        return 200, {"summary": dict(day=self.day, open_exposures=count, overdue=late,
                                     exploited_open=exploited, risk=risk)}

    def plan(self, _, body):
        day, slots = body["day"], body["slots"]
        require(day not in self.planned, 409, "already_planned")
        upgrades = self.choose(day, slots) if slots else []
        self.planned.add(day)
        return 201, {"plan": dict(body, upgrades=upgrades)}

    def choose(self, day, slots):
        """Estimate loss until the next window, including newly opened exposures.

        Use per-mille units. Give unflagged likelihood a discounted influence
        over future days while charging today's exact risk. Equal-risk targets
        favor the oldest fix to keep more future upgrades available.
        """
        candidates = []
        targets = {}
        decisions = {}
        for did, entries in self.open.items():
            dep = self.deployments[did]
            if not entries or day % 7 not in dep["windows"]:
                continue
            gap = min((w - day - 1) % 7 + 1 for w in dep["windows"])
            for pkg, text in self.running[did].items():
                current = self.hits[pkg][text]
                if not current:
                    continue
                if pkg not in targets:
                    # Sort once per package for all eligible deployments.
                    targets[pkg] = sorted(self.releases[pkg], key=self.releases[pkg].get)
                late_days = {}
                for aid in current:
                    due = entries[aid] + deadline(self.advisories[aid]["severity"])
                    late_days[aid] = min(gap, max(0, day + gap - 1 - due))
                signature = (pkg, text, gap, frozenset(late_days.items()))
                if signature not in decisions:
                    decisions[signature] = self.best_target(pkg, text, targets[pkg], gap, late_days)
                best = decisions[signature]
                if best is not None:
                    gain, target = best
                    candidates.append((-gain * dep["criticality"], did, pkg, target))
        return [dict(deployment_id=d, package=p, version=v)
                for _, d, p, v in sorted(candidates)[:slots]]

    def best_target(self, pkg, text, ordered, gap, late_days):
        current = self.hits[pkg][text]
        costs = {}
        for aid in self.intervals[pkg]:
            adv = self.advisories[aid]
            weighted_days = gap + 4 * late_days.get(aid, 0)
            if adv["exploited_day"] is not None:
                factor = 10000 * weighted_days
            else:
                today = 5 if late_days.get(aid) == gap else 1
                factor = 1000 * weighted_days + 9 * adv["likelihood"] * (weighted_days - today) // 2
            costs[aid] = adv["severity"] * factor
        best = None
        for target in ordered[ordered.index(text) + 1:]:
            remaining = self.hits[pkg][target]
            closed = current - remaining
            if not closed:
                continue
            gain = sum(costs[a] for a in closed) - sum(costs[a] for a in remaining - current)
            if best is None or gain > best[0]:
                best = gain, target
            if not remaining:
                break
        return best
