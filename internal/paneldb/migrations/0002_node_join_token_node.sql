-- A join token is issued for one pre-registered node row: the admin adds the node
-- (hostname, endpoint, roles), gets a single-use token, and the agent redeems it at
-- enrollment to receive that node's certificate.
ALTER TABLE node_join_tokens
    ADD COLUMN node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE CASCADE;

CREATE INDEX node_join_tokens_node_idx ON node_join_tokens (node_id);
