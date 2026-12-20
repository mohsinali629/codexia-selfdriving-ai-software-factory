"""Plan compatible upgrades without changing scans or release metadata."""
from collections import defaultdict
from fractions import Fraction

from domain import deadline


def holds(v, bounds):
    lo, hi = bounds
    return v is not None and (lo is None or lo <= v) and (hi is None or v < hi)


class Deployment:
    """A local search with immutable targets for upgrades already selected."""

    def __init__(self, fleet, did, day, targets):
        self.fleet = fleet
        self.did = did
        self.running = fleet.running[did]
        self.selected = {}
        self.targets = targets
        self.incoming = defaultdict(list)
        for pkg, old in self.running.items():
            for dep, bounds in fleet.requirements.get((pkg, old), {}).items():
                self.incoming[dep].append((pkg, bounds))
        record = fleet.deployments[did]
        self.gap = min((w - day - 1) % 7 + 1 for w in record["windows"])
        self.criticality = record["criticality"]
        self.day = day
        self.costs = {}
        self.choices = {}

    def slot(self, pkg, v):
        return pkg, v, self.did if pkg[0] == "plain" else ""

    def cost(self, aid):
        # Exact current risk plus discounted likelihood until the next window.
        if aid not in self.costs:
            adv = self.fleet.advisories[aid]
            opened = self.fleet.open[self.did].get(aid, self.day)
            due = opened + deadline(adv["severity"])
            late = min(self.gap, max(0, self.day + self.gap - 1 - due))
            days = self.gap + 4 * late
            today = 5 if self.day > due else 1
            factor = (10000 * days if adv["exploited_day"] is not None else
                      1000 * days + 9 * adv["likelihood"] * (days - today) // 2)
            self.costs[aid] = adv["severity"] * self.criticality * factor
        return self.costs[aid]

    def options(self, pkg):
        if pkg not in self.choices:
            old = self.running[pkg]
            hits = self.fleet.hits[pkg]
            options = {}
            for v in self.targets[pkg]:
                if v <= old:
                    continue
                removed = hits[old] - hits[v]
                gain = sum(map(self.cost, removed)) - sum(map(self.cost, hits[v] - hits[old]))
                options[v] = (gain, bool(removed))
            self.choices[pkg] = options
        return self.choices[pkg]

    def complete(self, changes, paid, budget):
        """Branch only on forced changes. Each branch fixes one more version.

        An unsatisfied edge incident to a fixed target forces the other
        endpoint to change. If both are fixed or a package is absent, this
        branch cannot succeed. Unrelated broken edges are allowed by rule 3.
        """
        fixed = self.selected | changes
        forced = set()
        for pkg, v in fixed.items():
            for dep, bounds in self.fleet.requirements.get((pkg, v), {}).items():
                if not holds(fixed.get(dep, self.running.get(dep)), bounds):
                    if dep in fixed or dep not in self.running:
                        return None
                    forced.add(dep)
            for client, bounds in self.incoming.get(pkg, ()):
                if client not in fixed and not holds(v, bounds):
                    forced.add(client)
        if not forced:
            return changes

        # Reject incompatible targets before branching. Different packages
        # cannot share a slot, so each without a paid option adds a lower bound.
        smallest = None
        required = 0
        for pkg in sorted(forced):
            choices = []
            for v, (gain, _) in self.options(pkg).items():
                extra = int(self.slot(pkg, v) not in paid)
                if extra > budget:
                    continue
                requirements = self.fleet.requirements.get((pkg, v), {})
                if any(q not in self.running or (q in fixed and not holds(fixed[q], span))
                       for q, span in requirements.items()):
                    continue
                if any(not holds(v, bounds) for q, t in fixed.items()
                       if (bounds := self.fleet.requirements.get((q, t), {}).get(pkg)) is not None):
                    continue
                choices.append((extra, -gain, v))
            if not choices:
                return None
            required += min(choices)[0]
            if required > budget:
                return None
            if smallest is None or len(choices) < len(smallest):
                branch, smallest = pkg, choices
        for extra, _, v in sorted(smallest):
            result = self.complete(changes | {branch: v}, paid, budget - extra)
            if result is not None:
                return result
        return None

    def bundle(self, pkg, v, paid, remaining):
        if pkg in self.selected:
            return None
        extra = int(self.slot(pkg, v) not in paid)
        if extra <= remaining:
            return self.complete({pkg: v}, paid, remaining - extra)
        return None


def choose(fleet, day, slots):
    if not slots:
        return []
    if not any(fleet.requirements.values()):
        return fleet.choose(day, slots)

    targets = {p: sorted(v for v in versions if (p, v) not in fleet.yanked)
               for p, versions in fleet.releases.items()}
    groups = defaultdict(dict)
    deployments = {}
    for did, entries in fleet.open.items():
        if not entries or day % 7 not in fleet.deployments[did]["windows"]:
            continue
        if any(a <= day <= b for a, b in fleet.freezes.get(did, ())):
            continue
        local = deployments[did] = Deployment(fleet, did, day, targets)
        for pkg, old in local.running.items():
            if not fleet.hits[pkg][old]:
                continue
            for v, (_, closes) in local.options(pkg).items():
                if not closes:
                    continue
                changes = local.bundle(pkg, v, set(), slots)
                if changes:
                    key = tuple(sorted(local.slot(p, t) for p, t in changes.items()))
                    gain = sum(local.options(p)[t][0] for p, t in changes.items())
                    groups[key][did] = gain, pkg, v

    # Prioritize aggregate benefit per slot. A second pass handles harmful
    # choices when mandatory. Re-solve each seed against committed targets.
    ranked = []
    for key, rows in groups.items():
        benefit = sum(max(0, row[0]) for row in rows.values())
        ranked.append((-Fraction(benefit, len(key)), len(key), key))
    paid = set()
    deferred = []

    def consider(did, pkg, v, mandatory=False):
        local = deployments[did]
        changes = local.bundle(pkg, v, paid, slots - len(paid))
        if not changes:
            return
        gain = sum(local.options(p)[t][0] for p, t in changes.items())
        if gain < 0 and not mandatory:
            deferred.append((-gain, did, pkg, v))
            return
        local.selected.update(changes)
        paid.update(local.slot(p, t) for p, t in changes.items())

    for _, _, key in sorted(ranked):
        for did, (_, pkg, v) in sorted(groups[key].items()):
            consider(did, pkg, v)
    for _, did, pkg, v in sorted(deferred):
        if len(paid) == slots:
            break
        consider(did, pkg, v, mandatory=True)

    # Different seeds may have generated the same ranked bundle. Check
    # every remaining seed independently for mandatory fill. A failed
    # seed cannot become feasible later: the intervening additions plus
    # that later extension would already have fit the earlier budget.
    for did, local in sorted(deployments.items()):
        if len(paid) == slots:
            break
        for pkg, old in sorted(local.running.items()):
            if pkg in local.selected or not fleet.hits[pkg][old]:
                continue
            for v, (_, closes) in local.options(pkg).items():
                if closes and len(paid) < slots:
                    consider(did, pkg, v, mandatory=True)
                if pkg in local.selected:
                    break
    return [dict(deployment_id=did, ecosystem=p[0], package=p[1], version=fleet.releases[p][v])
            for did, local in sorted(deployments.items()) for p, v in sorted(local.selected.items())]
