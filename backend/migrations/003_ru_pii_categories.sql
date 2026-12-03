-- Expand entity_category with 152-FZ Russian PII and payment card categories.
-- Update policy publication guard to check completeness against all enum values dynamically.
ALTER TYPE entity_category ADD VALUE IF NOT EXISTS 'INN';
ALTER TYPE entity_category ADD VALUE IF NOT EXISTS 'SNILS';
ALTER TYPE entity_category ADD VALUE IF NOT EXISTS 'BANK_CARD';

CREATE OR REPLACE FUNCTION guard_policy_version_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    category_count integer;
    expected_count integer;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'draft' THEN
            RAISE EXCEPTION 'policy version must be created as a draft';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.status = 'published' THEN
        RAISE EXCEPTION 'published policy versions are immutable';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    IF NEW.status = 'published' THEN
        SELECT count(*) INTO category_count
          FROM policy_rules WHERE policy_version_id = NEW.id;
        SELECT array_length(enum_range(NULL::entity_category), 1) INTO expected_count;
        IF category_count <> expected_count THEN
            RAISE EXCEPTION 'published policy must define all categories';
        END IF;
        IF EXISTS (
            SELECT 1
              FROM policy_dictionaries pd
              JOIN dictionary_versions dv ON dv.id = pd.dictionary_version_id
             WHERE pd.policy_version_id = NEW.id AND dv.status <> 'published'
        ) THEN
            RAISE EXCEPTION 'published policy can only reference published dictionaries';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
