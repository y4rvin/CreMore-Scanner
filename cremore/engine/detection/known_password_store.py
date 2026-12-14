"""Load a bounded password-HMAC snapshot from this installation's observations."""

from sqlalchemy import select

from cremore.engine.detection.literal_context_engine import INDEX_POLICY
from cremore.engine.detection.python_literal_engine import MAX_KNOWN_PASSWORDS
from cremore.engine.store.schema import credentials, exposures, findings
from cremore.utils.database import Database


def snapshot_query(key_id):
    """Only explicit authentication evidence can seed an installation HMAC index."""
    original = exposures.c.metadata['literal_basis'].as_string()
    return (select(credentials.c.fingerprint)
            .join(exposures, exposures.c.credential_id == credentials.c.id)
            .join(findings, findings.c.credential_id == credentials.c.id)
            .where(credentials.c.credential_type == 'GENERIC_PASSWORD',
                   exposures.c.metadata['index_eligible'].as_boolean().is_(True),
                   exposures.c.metadata['index_policy'].as_string() == INDEX_POLICY,
                   exposures.c.metadata[('issuer_comparison', 'key_id')].as_string() == key_id,
                   exposures.c.status.not_in(('FALSE_POSITIVE', 'IGNORED')),
                   findings.c.workflow_status.not_in(('FALSE_POSITIVE', 'IGNORED')),
                   original.is_(None) | (original != 'KNOWN_PASSWORD_LITERAL'))
            .distinct().order_by(credentials.c.fingerprint).limit(MAX_KNOWN_PASSWORDS + 1))


def load_snapshot(repo, key_id):
    """Read fingerprints only; replicas never bootstrap their own trusted index."""
    with repo.engine.connect() as connection:
        rows = Database.rows(connection, snapshot_query(key_id))
    if len(rows) > MAX_KNOWN_PASSWORDS:
        raise ValueError('KNOWN_PASSWORD_INDEX_LIMIT')
    return frozenset(row['fingerprint'] for row in rows)
