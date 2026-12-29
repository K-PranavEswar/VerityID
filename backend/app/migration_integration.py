"""Preserve early integration rows while allowing a request before holder linking."""
from sqlalchemy.schema import CreateTable
from .database import engine
from .models import IntegrationFlow


def migrate_integration():
    connection=engine.raw_connection()
    try:
        connection.commit()
        columns=connection.execute('PRAGMA table_info(integration_flows)').fetchall()
        if not columns or not any(row[1] in ('user_id','login_session') and row[3] for row in columns):
            return
        connection.execute('PRAGMA foreign_keys=OFF')
        connection.execute('BEGIN IMMEDIATE')
        statement=str(CreateTable(IntegrationFlow.__table__).compile(engine)).replace('CREATE TABLE integration_flows (','CREATE TABLE integration_flows_updated (',1)
        connection.execute(statement)
        names=','.join('"'+row[1]+'"' for row in columns)
        connection.execute('INSERT INTO integration_flows_updated('+names+') SELECT '+names+' FROM integration_flows')
        connection.execute('DROP TABLE integration_flows')
        connection.execute('ALTER TABLE integration_flows_updated RENAME TO integration_flows')
        if connection.execute('PRAGMA foreign_key_check').fetchall():
            raise RuntimeError('Integration migration foreign key validation failed')
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.execute('PRAGMA foreign_keys=ON')
        connection.close()
