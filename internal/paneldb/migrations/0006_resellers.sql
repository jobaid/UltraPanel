-- Phase 3, slice 4: resellers. A reseller principal has a package (account cap, plans it
-- may sell, disk it may hand out) and manages the accounts whose reseller_id is theirs.
ALTER TABLE reseller_packages
    ADD COLUMN description text NOT NULL DEFAULT '',
    ADD CONSTRAINT reseller_packages_name_len CHECK (char_length(name) BETWEEN 1 AND 64),
    ADD CONSTRAINT reseller_packages_limits CHECK (max_accounts >= 0 AND max_disk_mb >= 0);

-- Who suspended an account: the provider (an admin or billing) or the account's reseller.
-- A reseller can lift only their own suspensions.
ALTER TABLE accounts ADD COLUMN suspended_by text CHECK (suspended_by IN ('provider','reseller'));
UPDATE accounts SET suspended_by = 'provider' WHERE status = 'suspended';

-- accounts.reseller_id must name a reseller (a foreign key can't check the kind).
CREATE FUNCTION accounts_reseller_is_reseller() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.reseller_id IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM principals WHERE id = NEW.reseller_id AND kind = 'reseller') THEN
        RAISE EXCEPTION 'accounts.reseller_id must name a reseller' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER accounts_reseller_is_reseller BEFORE INSERT OR UPDATE OF reseller_id ON accounts
    FOR EACH ROW EXECUTE FUNCTION accounts_reseller_is_reseller();
