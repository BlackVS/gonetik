CREATE TABLE security_decision_revisions (
 cve TEXT NOT NULL,
 version TEXT NOT NULL,
 revision INTEGER NOT NULL,
 PRIMARY KEY(version,cve)
) WITHOUT ROWID;

CREATE TRIGGER security_decision_insert_revision AFTER INSERT ON security_decisions
BEGIN
 INSERT INTO security_decision_revisions(cve,version,revision) VALUES(NEW.cve,NEW.version,1)
 ON CONFLICT(version,cve) DO UPDATE SET revision=revision+1;
END;

CREATE TRIGGER security_decision_end_revision AFTER UPDATE OF ended_at,ended_by,end_reason ON security_decisions
BEGIN
 INSERT INTO security_decision_revisions(cve,version,revision) VALUES(NEW.cve,NEW.version,1)
 ON CONFLICT(version,cve) DO UPDATE SET revision=revision+1;
END;

CREATE TRIGGER security_decision_delete_revision AFTER DELETE ON security_decisions
BEGIN
 INSERT INTO security_decision_revisions(cve,version,revision) VALUES(OLD.cve,OLD.version,1)
 ON CONFLICT(version,cve) DO UPDATE SET revision=revision+1;
END;
