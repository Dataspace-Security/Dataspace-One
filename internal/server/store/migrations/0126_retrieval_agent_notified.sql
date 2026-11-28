-- Whether the person at the device was actually told about a file retrieval.
--
-- employee_notified is what the analyst asked for when requesting the file.
-- It is not what happened: the agent has a desktop notifier only on Windows,
-- and elsewhere its notice goes to a log nobody at the device reads. The agent
-- reports which in its answer to the retrieve_file command, and this column
-- keeps that answer.
--
-- Null until the agent has answered (and for retrievals answered by an agent
-- that predates the report); the console shows nothing for null rather than
-- guess.

alter table file_retrievals add column agent_notified boolean;
