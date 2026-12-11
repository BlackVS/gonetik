DROP TRIGGER security_decisions_version;
CREATE TABLE security_decisions_new (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
 cve TEXT NOT NULL,
 version TEXT NOT NULL,
 version_epoch INTEGER NOT NULL,
 evidence_digest TEXT NOT NULL,
 evidence_json BLOB NOT NULL CHECK(length(evidence_json) BETWEEN 1 AND 1048576),
 verdict TEXT NOT NULL CHECK(verdict IN ('applicable','not_applicable')),
 rationale TEXT NOT NULL CHECK(length(rationale) BETWEEN 0 AND 2048),
 actor TEXT NOT NULL,
 created_at TEXT NOT NULL,
 ended_at TEXT NOT NULL DEFAULT '',
 ended_by TEXT NOT NULL DEFAULT '',
 end_reason TEXT NOT NULL DEFAULT ''
);
INSERT INTO security_decisions_new SELECT * FROM security_decisions;
UPDATE sqlite_sequence SET seq = MAX(seq, COALESCE((SELECT seq FROM sqlite_sequence WHERE name='security_decisions'), 0)) WHERE name='security_decisions_new';
DROP TABLE security_decisions;
ALTER TABLE security_decisions_new RENAME TO security_decisions;
CREATE INDEX security_decisions_device ON security_decisions(device_id,id DESC);
CREATE INDEX security_decisions_version_history ON security_decisions(version,cve,id DESC) WHERE device_id IS NULL;
CREATE UNIQUE INDEX security_decisions_version_active ON security_decisions(cve,version) WHERE device_id IS NULL AND ended_at='';
CREATE UNIQUE INDEX security_decisions_active ON security_decisions(device_id,cve) WHERE ended_at='';
CREATE TRIGGER security_decisions_version AFTER UPDATE OF os_version ON devices
WHEN OLD.os_version IS NOT NEW.os_version
BEGIN
 UPDATE devices SET security_version_epoch=security_version_epoch+1 WHERE id=NEW.id;
 UPDATE security_decisions SET ended_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),ended_by='system',end_reason='RouterOS version changed' WHERE device_id=NEW.id AND ended_at='';
END;
