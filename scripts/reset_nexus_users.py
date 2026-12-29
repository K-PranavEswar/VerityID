"""Explicit maintenance command for the inspected regular-user-only Nexus schema."""
import hashlib
import json
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def schema(db):
    return db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name").fetchall()


def rows(db, table):
    return Counter(map(repr, db.execute('SELECT * FROM "'+table+'"').fetchall()))


def main():
    nexus = ROOT/'NexusSocial/data/nexus.sqlite3'
    verity = ROOT/'backend/data/verityid.db'
    application = json.loads((ROOT/'NexusSocial/data/integration.json').read_text())['application_id']
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    backups = {}
    for name, path in (('nexus',nexus),('verity',verity)):
        backup=path.with_name(path.stem+'-before-user-reset-'+stamp+path.suffix)
        with closing(sqlite3.connect(path)) as source, closing(sqlite3.connect(backup)) as target:
            source.backup(target)
            assert target.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        backups[name]=str(backup)
    with closing(sqlite3.connect(nexus)) as n, closing(sqlite3.connect(verity)) as v:
        n.execute('PRAGMA foreign_keys=ON');v.execute('PRAGMA foreign_keys=ON')
        columns={row[1] for row in n.execute('PRAGMA table_info(users)')}
        # Stop for review if role support is introduced; never infer privileges from a name.
        assert columns=={'id','username','email','display_name','password_hash','status','checked_at','created_at'}, 'User schema changed; administrator preservation needs review'
        expected={'users','sessions','posts','comments','likes','checks','pending_verifications','webhook_receipts','webhook_nonces'}
        tables={row[0] for row in n.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        assert tables==expected, 'Nexus schema changed; inspect dependent tables before resetting'
        original_schema=schema(n),schema(v)
        vtables=[row[0] for row in v.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        protected={table:rows(v,table) for table in vtables if table not in ('external_identity_links','integration_flows')}
        n.execute('BEGIN IMMEDIATE');v.execute('BEGIN IMMEDIATE')
        ids=[row[0] for row in n.execute('SELECT id FROM users')]
        deleted={}
        for table in ('likes','comments','posts','checks','pending_verifications','sessions','users'):
            deleted[table]=n.execute('DELETE FROM "'+table+'"').rowcount
        links=flows=0
        for subject in ids:
            links+=v.execute('DELETE FROM external_identity_links WHERE application_id=? AND subject_id=?',(application,subject)).rowcount
            flows+=v.execute("UPDATE integration_flows SET decision='REJECT',reason='External Nexus account deleted by maintenance',expires_at=? WHERE application_id=? AND subject_id=?",
                (datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),application,subject)).rowcount
        for table in ('posts','comments','checks'):
            n.execute('DELETE FROM sqlite_sequence WHERE name=?',(table,))
        for db in (n,v):
            assert db.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
            assert not db.execute('PRAGMA foreign_key_check').fetchall()
        assert (schema(n),schema(v))==original_schema
        assert all(rows(v,table)==value for table,value in protected.items()), 'Protected VerityID data changed'
        v.commit();n.commit()
        report={'backups':backups,'deleted_nexus_records':deleted,'removed_external_links':links,'expired_external_flows':flows,
            'reset_sequences':['posts','comments','checks'],'schemas':'preserved','verity_protected_tables':len(protected),
            'verity_admin_count':v.execute("SELECT COUNT(*) FROM users WHERE role='Admin'").fetchone()[0]}
        report_path=ROOT/'NexusSocial/data'/('user-reset-'+stamp+'.json')
        report_path.write_text(json.dumps(report,indent=2))
        print(json.dumps(report,indent=2))


if __name__=='__main__':
    main()
