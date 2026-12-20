"""Fleet rules. The journal serializes prepare, retry/time checks and execution."""
import re
import heapq
from versions import version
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


ECOSYSTEMS = ("plain", "wren", "heron", "crane")


def normalized(obj):
    eco = obj.get("ecosystem", "plain")
    require(eco in ECOSYSTEMS)
    package(obj["package"])
    return dict(obj, ecosystem=eco)


def identity(obj):
    return obj["ecosystem"], obj["package"]


def parse(eco, text):
    require(isinstance(text, str) and len(text) <= 64)
    try:
        return version(eco, text)
    except ValueError:
        raise Error(422, "validation_failed") from None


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
    ("POST", "/yanks", ("feed",), "yank"),
    ("POST", "/freezes", ("ops", "team"), "freeze"),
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
        self.releases = defaultdict(dict)  # package -> version key -> released text
        self.hits = defaultdict(dict)  # package -> version key -> affected advisory ids
        self.planned = set()
        self.yanked = set()
        self.freezes = defaultdict(list)
        self.spelling = {}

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
        elif action == "freeze":
            fields(body, "day deployment_id from until")
            identifier(body["deployment_id"])
            integer(body["from"], body["day"])
            integer(body["until"], body["from"])
            return lambda: self.freeze(team, body)
        elif action in ("release", "yank"):
            fields({"ecosystem": "plain", **body}, "day ecosystem package version")
            body = normalized(body)
            key = parse(body["ecosystem"], body["version"])
        elif action == "publish":
            fields({"ecosystem": "plain", **body}, "day ecosystem package advisory_id ranges severity likelihood")
            body = normalized(body)
            identifier(body["advisory_id"])
            integer(body["severity"], 0, 100)
            integer(body["likelihood"], 0, 1000)
            ranges = body["ranges"]
            require(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
            intervals = []
            for item in ranges:
                fields(item, "introduced fixed")
                lo, hi = (parse(body["ecosystem"], item[k]) if item[k] is not None else None
                          for k in ("introduced", "fixed"))
                require(lo is None or hi is None or lo < hi)
                intervals.append((lo, hi))
            return lambda: self.publish(intervals, body)
        elif action == "exploit":
            fields(body, "day")
        elif action == "scan":
            fields(body, "day packages")
            require(isinstance(body["packages"], list))
            running = {}
            spelling = {}
            for item in body["packages"]:
                require(isinstance(item, dict))
                fields({"ecosystem": "plain", **item}, "ecosystem package version")
                item = normalized(item)
                pkg = identity(item)
                require(pkg not in running)
                running[pkg] = parse(pkg[0], item["version"])
                spelling[pkg] = item["version"]
            return lambda: self.scan(key, body["day"], running, spelling)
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

    def freeze(self, team, body):
        did = body["deployment_id"]
        require(self.visible(did, team), 404, "not_found")
        self.freezes[did].append((body["from"], body["until"]))
        return 201, {"freeze": body}

    def yank(self, v, body):
        pkg = identity(body)
        require(v in self.releases.get(pkg, {}), 409, "unknown_release")
        require((pkg, v) not in self.yanked, 409, "already_yanked")
        self.yanked.add((pkg, v))
        return 200, {"yank": dict(body, version=self.releases[pkg][v])}

    def release(self, v, body):
        pkg = identity(body)
        require(v not in self.releases.get(pkg, {}), 409, "already_released")
        self.releases[pkg][v] = body["version"]
        self.hits[pkg][v] = {a for a, spans in self.intervals[pkg].items() if affected(v, spans)}
        return 201, {"release": body}

    def publish(self, intervals, body):
        aid, pkg = body["advisory_id"], identity(body)
        require(aid not in self.advisories, 409, "already_exists")
        adv = dict(body, exploited_day=None)
        adv["published_day"] = adv.pop("day")
        self.advisories[aid] = adv
        self.intervals[pkg][aid] = intervals
        for v in self.releases[pkg]:
            if affected(v, intervals):
                self.hits[pkg][v].add(aid)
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

    def scan(self, did, day, running, spelling):
        require(all(v in self.releases.get(p, {}) for p, v in running.items()), 409, "unknown_release")
        old = self.open[did]
        self.open[did] = {a: old.get(a, day) for p, v in running.items() for a in self.hits[p][v]}
        self.running[did] = running
        self.spelling[did] = spelling
        packages = [dict(ecosystem=e, package=p, version=spelling[e, p]) for e, p in sorted(running)]
        dep = dict(self.deployments[did], packages=packages, last_scan_day=day)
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
        eco = query.get("ecosystem")
        require(eco is None or eco in ECOSYSTEMS)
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
        return lambda: self.page(team, selected, cursor, limit, eco)

    def page(self, team, selected, cursor, limit, eco):
        rows = []
        for did in sorted(self.open) if selected is None else [selected]:
            if did < cursor[0] or not self.visible(did, team):
                continue
            for aid in sorted(self.open[did]):
                if (did, aid) <= cursor:
                    continue
                adv = self.advisories[aid]
                if eco is not None and adv["ecosystem"] != eco:
                    continue
                if len(rows) == limit:
                    return 200, {"exposures": rows, "has_more": True}
                pkg = identity(adv)
                opened = self.open[did][aid]
                due = opened + deadline(adv["severity"])
                rows.append(dict(deployment_id=did, advisory_id=aid, ecosystem=pkg[0], package=pkg[1],
                                 version=self.spelling[did][pkg], opened_day=opened,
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
        return 200, dict(day=self.day, open_exposures=count, overdue=late,
                         exploited_open=exploited, risk=risk)

    def plan(self, _, body):
        day, slots = body["day"], body["slots"]
        require(day not in self.planned, 409, "already_planned")
        upgrades = self.choose(day, slots) if slots else []
        self.planned.add(day)
        return 201, {"plan": dict(body, upgrades=upgrades)}

    def choose(self, day, slots):
        """Rank slots by combined avoided loss until each deployment's next window."""
        targets = {}
        decisions = {}
        groups = defaultdict(list)
        for did, entries in self.open.items():
            dep = self.deployments[did]
            if not entries or day % 7 not in dep["windows"]:
                continue
            if any(start <= day <= end for start, end in self.freezes.get(did, ())):
                continue
            gap = min((w - day - 1) % 7 + 1 for w in dep["windows"])
            for pkg, v in self.running[did].items():
                current = self.hits[pkg][v]
                if not current:
                    continue
                if pkg not in targets:
                    targets[pkg] = sorted(t for t in self.releases[pkg] if (pkg, t) not in self.yanked)
                late_days = {}
                for aid in current:
                    due = entries[aid] + deadline(self.advisories[aid]["severity"])
                    late_days[aid] = min(gap, max(0, day + gap - 1 - due))
                signature = (pkg, v, gap, frozenset(late_days.items()))
                if signature not in decisions:
                    decisions[signature] = list(self.gains(pkg, v, targets[pkg], gap, late_days))
                choices = decisions[signature]
                if pkg[0] == "plain" and choices:
                    choices = [max(choices, key=lambda item: item[0])]
                for gain, target in choices:
                    slot = (pkg, target, did if pkg[0] == "plain" else "")
                    groups[slot].append((gain * dep["criticality"], did))

        # Each slot's initial score bounds its benefit as other slots claim
        # deployments. Recompute only the leading slot until it stays on top.
        queue = [(-sum(max(g, 0) for g, _ in rows), slot) for slot, rows in groups.items()]
        heapq.heapify(queue)
        chosen = set()
        upgrades = []
        deferred = {}
        while queue and slots:
            bound, slot = heapq.heappop(queue)
            pkg, target, _ = slot
            rows = [(g, d) for g, d in groups[slot] if (d, pkg) not in chosen]
            if not rows:
                continue
            useful = [(g, d) for g, d in rows if g >= 0]
            # If every option increases risk, rule 4 still requires filling
            # a spare slot. Limit harm to the least costly single upgrade.
            if not useful:
                useful = [max(rows)]
            score = -sum(g for g, _ in useful)
            if score > bound:
                heapq.heappush(queue, (score, slot))
                continue
            for gain, did in rows:
                if gain < 0 and ((did, pkg) not in deferred or gain > deferred[did, pkg][0]):
                    deferred[did, pkg] = gain, target
            for _, did in sorted(useful):
                chosen.add((did, pkg))
                upgrades.append(dict(deployment_id=did, ecosystem=pkg[0], package=pkg[1],
                                     version=self.releases[pkg][target]))
            slots -= 1
        # With capacity left, even a harmful fix on an already paid-for
        # target is mandatory if the deployment still has no upgrade.
        if slots:
            for (did, pkg), (_, target) in sorted(deferred.items()):
                if (did, pkg) not in chosen:
                    upgrades.append(dict(deployment_id=did, ecosystem=pkg[0], package=pkg[1],
                                         version=self.releases[pkg][target]))
        return upgrades

    def gains(self, pkg, v, ordered, gap, late_days):
        """Charge exact risk today and discount future unflagged likelihood."""
        current = self.hits[pkg][v]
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
        for target in ordered:
            if not v < target:
                continue
            remaining = self.hits[pkg][target]
            closed = current - remaining
            if closed:
                yield (sum(costs[a] for a in closed) - sum(costs[a] for a in remaining - current),
                       target)
            if not remaining:
                break
