-- The peer's id on the router, so gonetik can remove/disable it directly.
ALTER TABLE wg_peers ADD COLUMN router_peer_id TEXT NOT NULL DEFAULT '';
