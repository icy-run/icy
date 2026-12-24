-- When a freeze last covered a waiting held action. A yes given before that doesn't count.

ALTER TABLE held_actions ADD COLUMN frozen_at TEXT;
