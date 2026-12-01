-- PutServerSettings (store/server_settings.go) upserts an updated_by value --
-- the owner who last saved the card -- but 0347 never created the column, so
-- every save failed with 'column "updated_by" does not exist' and the whole
-- Settings > Server card (fail-closed, HSTS, egress lock, MFA, backup
-- retention, instance/console names) was unsaveable.

-- Nullable: rows written before this migration, and any system write, carry
-- no actor. No FK to users: an owner's account may be removed later, and the
-- audit log already records who changed settings -- this column is the
-- denormalized "last saved by" the card shows.

alter table server_settings
    add column if not exists updated_by uuid;
