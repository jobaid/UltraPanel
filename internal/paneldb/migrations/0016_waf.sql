-- Phase 6, slice 4: the web application firewall per site (ADR-030).
ALTER TABLE domains
    ADD COLUMN waf_mode       text  NOT NULL DEFAULT 'off' CHECK (waf_mode IN ('off', 'detect', 'on')),
    ADD COLUMN waf_exceptions int[] NOT NULL DEFAULT '{}' CHECK (cardinality(waf_exceptions) <= 50);
