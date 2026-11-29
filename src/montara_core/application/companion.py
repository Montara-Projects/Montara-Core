"""Trusted in-process H3.2 boundary, NOT a network/device authentication API."""
from typing import Protocol
from montara_core.domain.companion import validate_scope, validate_clock
from montara_core.domain.jobs import validate_key
from montara_core.domain.projects import validate_id


class CompanionStore(Protocol):
    def create(self, actor, project, key, recipe_id, *, companion=False): ...
    def claim_companion(self, actor, job_id): ...
    def issue_companion(self, actor, ref, device_id, origin, environment, request_id, now, ttl, operation): ...
    def authorize_companion_execution(self, actor, ref, device_id, origin, environment, grant, envelope_sha256, now): ...
    def commit_companion(self, actor, ref, device_id, origin, environment, grant, envelope_sha256, candidate_manifest, location_id, now): ...
    def read_companion_receipt(self, actor, ref, device_id, origin, environment, grant, now): ...
    def revoke_companion(self, actor, ref, device_id, origin, environment, grant): ...


class CompanionService:
    def __init__(self, store: CompanionStore):
        self._store = store

    def create_job(self, actor, project, key, recipe_id):
        for value in (actor, project, recipe_id):
            validate_id(value)
        validate_key(key)
        return self._store.create(actor, project, key, recipe_id, companion=True)

    def claim(self, actor, job_id):
        validate_id(actor)
        validate_id(job_id)
        return self._store.claim_companion(actor, job_id)

    def _issue(self, actor, ref, device_id, origin, environment, request_id, now, ttl, operation):
        validate_scope(actor, ref, device_id, origin, environment)
        validate_key(request_id)
        validate_clock(now, ttl)
        return self._store.issue_companion(actor, ref, device_id, origin, environment, request_id, now, ttl, operation)

    def issue_execution(self, actor, ref, device_id, origin, environment, request_id, *, now, ttl=120):
        return self._issue(actor, ref, device_id, origin, environment, request_id, now, ttl, "execute")

    def issue_receipt(self, actor, ref, device_id, origin, environment, request_id, *, now, ttl=120):
        return self._issue(actor, ref, device_id, origin, environment, request_id, now, ttl, "receipt")[0]

    def authorize_execution(self, actor, ref, device_id, origin, environment, grant, envelope_sha256, *, now):
        """Revalidate before local I/O. Not a lease or guarantee of physical stop."""
        validate_scope(actor, ref, device_id, origin, environment)
        validate_clock(now)
        return self._store.authorize_companion_execution(actor, ref, device_id, origin, environment,
                                                          grant, envelope_sha256, now)

    def commit(self, actor, ref, device_id, origin, environment, grant, envelope_sha256, candidate_manifest, location_id, *, now):
        validate_scope(actor, ref, device_id, origin, environment)
        validate_clock(now)
        validate_id(location_id)
        return self._store.commit_companion(actor, ref, device_id, origin, environment, grant,
            envelope_sha256, candidate_manifest, location_id, now)

    def read_receipt(self, actor, ref, device_id, origin, environment, grant, *, now):
        validate_scope(actor, ref, device_id, origin, environment)
        validate_clock(now)
        return self._store.read_companion_receipt(actor, ref, device_id, origin, environment, grant, now)

    def revoke(self, actor, ref, device_id, origin, environment, grant):
        validate_scope(actor, ref, device_id, origin, environment)
        return self._store.revoke_companion(actor, ref, device_id, origin, environment, grant)
