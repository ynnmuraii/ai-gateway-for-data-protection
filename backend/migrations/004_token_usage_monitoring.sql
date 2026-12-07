-- Token accounting for monitoring. Counts and a fixed source label only:
-- no message text, response text, hashes or provider payloads are stored.
-- audit_events carries no triggers, and the runtime role already holds UPDATE
-- on the table, so the completion path can write these columns in place.
ALTER TABLE audit_events
    ADD COLUMN prompt_tokens integer,
    ADD COLUMN completion_tokens integer,
    ADD COLUMN total_tokens integer,
    ADD COLUMN token_source text;

ALTER TABLE audit_events
    ADD CONSTRAINT audit_prompt_tokens_nonnegative
        CHECK (prompt_tokens IS NULL OR prompt_tokens >= 0),
    ADD CONSTRAINT audit_completion_tokens_nonnegative
        CHECK (completion_tokens IS NULL OR completion_tokens >= 0),
    ADD CONSTRAINT audit_total_tokens_nonnegative
        CHECK (total_tokens IS NULL OR total_tokens >= 0),
    ADD CONSTRAINT audit_token_source_allowed
        CHECK (token_source IS NULL OR token_source IN ('provider', 'estimated', 'none')),
    ADD CONSTRAINT audit_token_columns_consistent CHECK (
        (
            prompt_tokens IS NULL AND completion_tokens IS NULL AND total_tokens IS NULL
            AND (token_source IS NULL OR token_source = 'none')
        ) OR (
            prompt_tokens IS NOT NULL AND completion_tokens IS NOT NULL AND total_tokens IS NOT NULL
            AND token_source IN ('provider', 'estimated')
        )
    );

CREATE INDEX audit_events_token_time_idx
    ON audit_events (occurred_at DESC)
    WHERE total_tokens IS NOT NULL;
