-- +goose Up
-- RFC 3339 requires an explicit UTC offset. Restrict the input before the cast
-- so DateStyle, TimeZone and special values like "today" cannot change the index.
-- +goose StatementBegin
CREATE FUNCTION deckard_finding_seen_at(check_name text, source text, reported_at timestamptz, evidence jsonb)
RETURNS timestamptz
LANGUAGE plpgsql IMMUTABLE STRICT AS $$
DECLARE
    raw text;
BEGIN
    IF (check_name, source) NOT IN (('ext.tetragon', 'ingest:tetragon'), ('ext.falco', 'ingest:falco')) THEN
        RETURN reported_at;
    END IF;
    raw := evidence->>'runtime_last_seen';
    IF raw IS NULL OR raw !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$' THEN
        RETURN NULL;
    END IF;
    BEGIN
        IF right(raw, 1) = 'Z' THEN
            RETURN raw::timestamptz;
        END IF;
        -- RFC 3339 permits offsets larger than PostgreSQL's time zone parser.
        RETURN (left(raw, -6) || 'Z')::timestamptz - right(raw, 6)::interval;
    EXCEPTION WHEN data_exception THEN
        -- Legacy/imported evidence can contain impossible dates.
        RETURN NULL;
    END;
END;
$$;
-- +goose StatementEnd

CREATE INDEX findings_seen_at_idx ON findings (deckard_finding_seen_at(check_name, source, last_seen, evidence));

-- +goose Down
DROP INDEX findings_seen_at_idx;
DROP FUNCTION deckard_finding_seen_at(text, text, timestamptz, jsonb);
