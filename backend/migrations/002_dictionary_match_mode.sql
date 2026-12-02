-- Add match_mode to dictionary_entries so corporate dictionaries can match
-- either exact values or case-insensitively (bounded by detector Unicode rules).
ALTER TABLE dictionary_entries
    ADD COLUMN match_mode text NOT NULL DEFAULT 'exact'
    CONSTRAINT dictionary_entry_match_mode CHECK (match_mode IN ('exact', 'case_insensitive'));
