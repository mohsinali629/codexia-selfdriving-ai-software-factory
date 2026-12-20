"""Plan from current observations. An earlier recommendation implies no installation."""
from collections import defaultdict
from fractions import Fraction

from planner import Deployment


class Candidate(Deployment):
    """Reuse dependency search, with acceptance scoped to this deployment and day."""

    def __init__(self, fleet, did, day, targets):
        super().__init__(fleet, did, day, targets)
        self.active = {aid for aid in fleet.open[did]
                       if fleet.accepted_until(did, aid, day) is None}

    def cost(self, aid):
        # An acceptance can also cover an exposure reopened by the target.
        if aid not in self.costs and self.fleet.accepted_until(self.did, aid, self.day) is not None:
            self.costs[aid] = 0
        return super().cost(aid)

    def fixes(self):
        for pkg, old in sorted(self.running.items()):
            hits = self.fleet.hits[pkg]
            active = self.active & hits[old]
            if not active:
                continue
            for v in self.options(pkg):
                if active - hits[v]:
                    yield pkg, v

    def gain(self, changes):
        return sum(self.options(p)[v][0] for p, v in changes.items())


def choose(fleet, day, slots):
    if not slots:
        return []
    targets = {p: sorted(v for v in versions if (p, v) not in fleet.yanked)
               for p, versions in fleet.releases.items()}
    groups = defaultdict(dict)
    locals_by_id = {}
    for did, entries in fleet.open.items():
        if not entries or day % 7 not in fleet.deployments[did]["windows"]:
            continue
        if any(start <= day <= end for start, end in fleet.freezes.get(did, ())):
            continue
        local = Candidate(fleet, did, day, targets)
        if not local.active:
            continue
        locals_by_id[did] = local
        for pkg, v in local.fixes():
            changes = local.bundle(pkg, v, set(), slots)
            if changes:
                key = tuple(sorted(local.slot(p, t) for p, t in changes.items()))
                # Count a coordinated fix once even if several of its
                # packages close exposures. Keep every seed for later use.
                groups[key].setdefault(did, (local.gain(changes), []))[1].append((pkg, v))

    # Prefer the greatest combined benefit per paid slot. The first search
    # estimated costs in isolation. Re-solve against the actual selections,
    # including shared targets available even after the budget is exhausted.
    def priority(key):
        benefit = sum(max(0, gain) for gain, _ in groups[key].values())
        return -Fraction(benefit, len(key)), len(key), key

    paid = set()
    deferred = []
    for key in sorted(groups, key=priority):
        for did, (_, seeds) in sorted(groups[key].items()):
            local = locals_by_id[did]
            for pkg, v in seeds:
                changes = local.bundle(pkg, v, paid, slots - len(paid))
                if not changes:
                    continue
                gain = local.gain(changes)
                if gain < 0:
                    deferred.append((-gain, did, pkg, v))
                    continue
                local.selected.update(changes)
                paid.update(local.slot(p, t) for p, t in changes.items())

    # Rule 4 may force a net loss. Try least harmful fixes first. A failed
    # seed never needs a retry: a later solution plus intervening selections
    # would already have been feasible under the earlier budget.
    for _, did, pkg, v in sorted(deferred):
        if len(paid) == slots:
            break
        local = locals_by_id[did]
        changes = local.bundle(pkg, v, paid, slots - len(paid))
        if changes:
            local.selected.update(changes)
            paid.update(local.slot(p, t) for p, t in changes.items())

    return [dict(deployment_id=did, ecosystem=p[0], package=p[1], version=fleet.releases[p][v])
            for did, local in sorted(locals_by_id.items()) for p, v in sorted(local.selected.items())]
