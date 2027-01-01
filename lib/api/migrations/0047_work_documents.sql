-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- The documents packages hand in (WP-145, ADR-0005)
--
-- A package hands in a report or a plan: a text in Markdown with the images
-- and files it names. Each delivery is a version of its own, 1, 2, 3, and
-- stays as it was handed in: the triggers below refuse to change or remove
-- one. `document` on the package is its latest, NULL without one.

ALTER TABLE work_packages ADD COLUMN document INTEGER CHECK (document > 0);

CREATE TABLE work_package_documents (
    package_id BIGINT NOT NULL REFERENCES work_packages (id),
    version INTEGER NOT NULL CHECK (version > 0),
    -- The text's first line that says something.
    title TEXT NOT NULL CHECK (title <> ''),
    -- Markdown, as it was handed in.
    body TEXT NOT NULL,
    -- sha256 over the text and its files, in hex: the same one sent again is
    -- the same delivery.
    sha CHAR(64) NOT NULL,
    created_by UUID NOT NULL,
    -- Which uz handed it in, when it said so.
    worker TEXT,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (package_id, version)
);

-- What its text names: images and files, by their path beside it.
CREATE TABLE work_package_document_files (
    package_id BIGINT NOT NULL,
    version INTEGER NOT NULL,
    name TEXT NOT NULL CHECK (name <> ''),
    content BYTEA NOT NULL,
    PRIMARY KEY (package_id, version, name),
    FOREIGN KEY (package_id, version) REFERENCES work_package_documents (package_id, version)
);

CREATE FUNCTION work_package_documents_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only: % refused', TG_TABLE_NAME, TG_OP;
END;
$$;

CREATE TRIGGER work_package_documents_append_only
    BEFORE UPDATE OR DELETE ON work_package_documents
    FOR EACH ROW EXECUTE FUNCTION work_package_documents_append_only();
CREATE TRIGGER work_package_documents_no_truncate
    BEFORE TRUNCATE ON work_package_documents
    FOR EACH STATEMENT EXECUTE FUNCTION work_package_documents_append_only();
CREATE TRIGGER work_package_document_files_append_only
    BEFORE UPDATE OR DELETE ON work_package_document_files
    FOR EACH ROW EXECUTE FUNCTION work_package_documents_append_only();
CREATE TRIGGER work_package_document_files_no_truncate
    BEFORE TRUNCATE ON work_package_document_files
    FOR EACH STATEMENT EXECUTE FUNCTION work_package_documents_append_only();
