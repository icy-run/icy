-- A signed receipt for each decision, call, result, answer and freeze. Each names the one before it
-- by hash, so `icy audit verify` sees an edit, a removal or an insertion here or in the logs.
--
-- These triggers only stop mistakes. Someone who can write this file can drop them, which is why
-- receipts are signed and the last hash is copied elsewhere.

CREATE TABLE IF NOT EXISTS receipts (
    seq     INTEGER PRIMARY KEY NOT NULL,
    call_id TEXT,
    body    TEXT NOT NULL,
    hash    TEXT NOT NULL CHECK (length(hash) = 64),
    sig     TEXT NOT NULL CHECK (length(sig) = 128)
);
CREATE INDEX IF NOT EXISTS idx_receipts_call ON receipts (call_id) WHERE call_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS trg_receipts_no_update
BEFORE UPDATE ON receipts
BEGIN
    SELECT RAISE(ABORT, 'receipts are append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_receipts_no_delete
BEFORE DELETE ON receipts
BEGIN
    SELECT RAISE(ABORT, 'receipts are append-only');
END;

-- The erasable side of a receipt. Without its salt, the hash in the receipt can't be used to guess
-- what the details were. `content` holds details that are in no other table.
CREATE TABLE IF NOT EXISTS receipt_details (
    seq     INTEGER PRIMARY KEY NOT NULL REFERENCES receipts (seq),
    salt    TEXT NOT NULL CHECK (length(salt) = 64),
    content TEXT
);

CREATE TRIGGER IF NOT EXISTS trg_receipt_details_no_update
BEFORE UPDATE ON receipt_details
BEGIN
    SELECT RAISE(ABORT, 'receipt details can only be erased');
END;
