CREATE TABLE dns_probes (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    names TEXT NOT NULL CHECK(length(names) <= 2031)
);
