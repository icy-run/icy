-- When a freeze that covered a waiting held action last started or ended. A yes given before that doesn't count.

ALTER TABLE held_actions ADD COLUMN frozen_at TEXT;
