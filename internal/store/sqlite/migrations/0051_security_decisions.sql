ALTER TABLE devices ADD COLUMN security_version_epoch INTEGER NOT NULL DEFAULT 0;
CREATE TABLE security_decisions (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 cve TEXT NOT NULL,
 version TEXT NOT NULL,
 version_epoch INTEGER NOT NULL,
 evidence_digest TEXT NOT NULL,
 evidence_json BLOB NOT NULL CHECK(length(evidence_json) BETWEEN 1 AND 1048576),
 verdict TEXT NOT NULL CHECK(verdict IN ('applicable','not_applicable')),
 rationale TEXT NOT NULL CHECK(length(rationale) BETWEEN 1 AND 2048),
 actor TEXT NOT NULL,
 created_at TEXT NOT NULL,
 ended_at TEXT NOT NULL DEFAULT '',
 ended_by TEXT NOT NULL DEFAULT '',
 end_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX security_decisions_device ON security_decisions(device_id,id DESC);
CREATE UNIQUE INDEX security_decisions_active ON security_decisions(device_id,cve) WHERE ended_at='';
CREATE TRIGGER security_decisions_version AFTER UPDATE OF os_version ON devices
WHEN OLD.os_version IS NOT NEW.os_version
BEGIN
 UPDATE devices SET security_version_epoch=security_version_epoch+1 WHERE id=NEW.id;
 UPDATE security_decisions SET ended_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),ended_by='system',end_reason='RouterOS version changed' WHERE device_id=NEW.id AND ended_at='';
END;
