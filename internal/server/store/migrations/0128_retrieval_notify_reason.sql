-- Why no notice was shown on the device for a file retrieval.
--
-- agent_notified (0126) says whether the agent got a notice onto the device's
-- screen. When it did not, the agent says why in its answer to the
-- retrieve_file command: no_session (no one signed in at the console), locked,
-- failed, timeout or no_notifier (an OS with no desktop notifier yet). A shown
-- notice proves it appeared, not that anyone read it.
--
-- Null when a notice was shown, none was asked for, or the agent has not
-- answered (or predates the report).

alter table file_retrievals add column notify_reason text;
