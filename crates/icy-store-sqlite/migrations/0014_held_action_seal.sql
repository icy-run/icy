-- Ties a held action to the exact call it is about, with a key that isn't in this file. Rows from
-- before have none, and a yes to them isn't used.
ALTER TABLE held_actions ADD COLUMN seal TEXT;
