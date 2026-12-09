-- Where each KEV catalogue came from: "upload" (an administrator's file) or
-- "cisa" (fetched by the server from cisa.gov over TLS). With sha256 and
-- imported_by this is the catalogue's provenance.
alter table patch_kev_imports add column source text not null default 'upload'
    check (source in ('upload', 'cisa'));
