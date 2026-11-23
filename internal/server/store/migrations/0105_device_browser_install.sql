-- What a device's agent finds set up for the DSS ONE browser extension: which
-- browsers have a force-install policy entry for it, which have its native
-- messaging host registered, and on Windows whether the machine is managed
-- (joined to a domain or Entra ID, in MDM, or in Chrome Browser Cloud
-- Management) -- Chrome and Edge ignore an off-store force-install on a
-- machine that is none of these.
--
-- jsonb rather than columns: it is shown, never queried across the fleet, and
-- its shape follows the browsers. Null is "not reported", which is every
-- agent before this one, and says nothing either way.
alter table devices
    add column health_browser_install jsonb;
